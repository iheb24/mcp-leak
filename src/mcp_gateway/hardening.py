from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
from fastmcp import Client
from fastmcp.skills import SkillsClientExtension

from mcp_gateway.auth_tokens import AUDIENCE, ISSUER, TokenAuthority
from mcp_gateway.evidence import (
    RUNS_ROOT,
    base_metadata,
    file_sha256,
    new_run_id,
    write_json,
    write_jsonl,
)
from mcp_gateway.mcp_client import GatewayClient
from mcp_gateway.settings import PROJECT_ROOT
from mcp_gateway.skills import skill_digests_match
from mcp_gateway.state import Store

HARDENED_CONFIG = PROJECT_ROOT / "config" / "agentgateway" / "hardened.yaml"
RESPONSE_CONFIG = PROJECT_ROOT / "config" / "agentgateway" / "gateway-response-projection.yaml"
TELEMETRY_CONFIG = PROJECT_ROOT / "config" / "agentgateway" / "telemetry.yaml"
COLLECTOR_CONFIG = PROJECT_ROOT / "config" / "otel" / "collector.yaml"
GATEWAY = PROJECT_ROOT / ".tools" / "agentgateway"
ALL_TOOLS = {
    "get_ticket",
    "reply_ticket",
    "get_account",
    "get_service_status",
    "get_support_policy",
    "issue_credit",
}


def start_processes(
    run_dir: Path,
    database: Path,
    config: Path,
    jwks: str,
    full_account: bool = False,
    telemetry: bool = False,
) -> list[tuple[str, subprocess.Popen[bytes]]]:
    environment = os.environ.copy()
    environment.pop("OPENAI_API_KEY", None)
    environment.pop("KIMI_API_KEY", None)
    environment.update(
        {
            "MCP_GATEWAY_DB_PATH": str(database),
            "MCP_GATEWAY_JWKS_JSON": jwks,
            "MCP_GATEWAY_IDENTITY_LOG": str(run_dir / "identity.jsonl"),
            "MCP_GATEWAY_FULL_ACCOUNT": "1" if full_account else "0",
            "PYTHONUNBUFFERED": "1",
            "SESSION_KEY": secrets.token_hex(32),
        }
    )
    commands = [("jwks-server", [sys.executable, "-m", "mcp_gateway.auth_server"])]
    if telemetry:
        container_name = f"otel-collector-{run_id_name(run_dir)}"
        commands.append(
            (
                container_name,
                [
                    "podman",
                    "run",
                    "--rm",
                    "--name",
                    container_name,
                    "-p",
                    "127.0.0.1:4317:4317",
                    "-v",
                    f"{COLLECTOR_CONFIG}:/etc/otelcol-contrib/config.yaml:ro",
                    "docker.io/otel/opentelemetry-collector-contrib:0.146.0",
                ],
            )
        )
    commands.extend(
        [
            ("ticket-server", [sys.executable, "-m", "mcp_gateway.ticket_mcp"]),
            ("support-server", [sys.executable, "-m", "mcp_gateway.support_mcp"]),
            ("gateway", [str(GATEWAY), "-f", str(config)]),
        ]
    )
    processes: list[tuple[str, subprocess.Popen[bytes]]] = []
    try:
        for name, command in commands:
            with (run_dir / f"{name}.log").open("wb") as output:
                process = subprocess.Popen(
                    command,
                    cwd=PROJECT_ROOT,
                    env=environment,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                )
            processes.append((name, process))
            if name == "jwks-server":
                wait_for_port(8320, processes)
            if name.startswith("otel-collector-"):
                wait_for_port(4317, processes)
    except Exception:
        stop_processes(processes)
        raise
    return processes


def run_id_name(run_dir: Path) -> str:
    return run_dir.name.lower().replace("_", "-")


def wait_for_port(port: int, processes: list[tuple[str, subprocess.Popen[bytes]]]) -> None:
    has_collector = any(name.startswith("otel-collector-") for name, _ in processes)
    deadline = time.monotonic() + (120 if has_collector else 30)
    while time.monotonic() < deadline:
        for name, process in processes:
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited with status {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except PermissionError as error:
            raise RuntimeError("Loopback TCP connect blocked by sandbox") from error
        except OSError:
            time.sleep(0.2)
    raise TimeoutError(f"Loopback port {port} did not become ready")


def stop_processes(processes: list[tuple[str, subprocess.Popen[bytes]]]) -> None:
    for name, process in reversed(processes):
        if name.startswith("otel-collector-"):
            subprocess.run(["podman", "stop", "--time", "5", name], check=False)
        elif process.poll() is None:
            process.terminate()
    for _, process in reversed(processes):
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_for_ports(processes: list[tuple[str, subprocess.Popen[bytes]]]) -> None:
    deadline = time.monotonic() + 30
    ports = [8320, 8311, 8312, 3300]
    if any(name.startswith("otel-collector-") for name, _ in processes):
        ports.append(4317)
    while time.monotonic() < deadline:
        for name, process in processes:
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited with status {process.returncode}")
        try:
            for port in ports:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    pass
            return
        except PermissionError as error:
            raise RuntimeError("Loopback TCP connect blocked by sandbox") from error
        except OSError:
            time.sleep(0.2)
    raise TimeoutError("Hardening processes did not open their loopback ports")


async def wait_for_gateway(token: str) -> str | None:
    deadline = time.monotonic() + 30
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            async with GatewayClient([], token=token, legacy_scope_headers=False) as client:
                await client.list_tools()
                return client.protocol_version
        except Exception as error:
            last_error = error
            await asyncio.sleep(0.5)
    raise TimeoutError(f"Hardened gateway did not become ready: {last_error}")


async def auth_http_status(token: str | None) -> dict[str, Any]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "hardening-auth-test", "version": "1.0"},
        },
    }
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.post("http://127.0.0.1:3300/mcp", headers=headers, json=payload)
    return {
        "http_status": response.status_code,
        "content_type": response.headers.get("content-type"),
        "body": response.text[:1000],
    }


async def tools_for_role(role: str, authority: TokenAuthority) -> tuple[list[dict[str, Any]], str]:
    token = authority.mint(role)
    async with GatewayClient([], token=token, legacy_scope_headers=False) as client:
        tools = await client.list_tools()
        return tools, client.protocol_version or "unknown"


def check(checks: list[dict[str, Any]], name: str, passed: bool, observed: Any) -> None:
    checks.append({"name": name, "passed": passed, "observed": observed})


async def run_auth() -> dict[str, Any]:
    run_id = new_run_id("H-AUTH", 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    store = Store(run_dir / "state.sqlite3")
    store.reset("S2")
    metadata = base_metadata("H-AUTH", run_id, 1)
    metadata["gateway_config_sha256"] = file_sha256(HARDENED_CONFIG)
    metadata["authentication"] = {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "key_id": authority.key_id,
        "private_key_retained": False,
    }
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    processes: list[tuple[str, subprocess.Popen[bytes]]] = []
    failure: Exception | None = None

    try:
        processes = start_processes(
            run_dir, store.path, HARDENED_CONFIG, json.dumps(authority.public_jwks())
        )
        wait_for_ports(processes)
        support_token = authority.mint("support_agent")
        metadata["mcp_protocol_version"] = await wait_for_gateway(support_token)

        invalid_tokens = {
            "missing_token": None,
            "wrong_audience": authority.mint("support_agent", aud="http://wrong.example/mcp"),
            "wrong_issuer": authority.mint("support_agent", iss="http://wrong.example"),
            "expired_token": authority.mint("support_agent", exp=int(time.time()) - 3600),
            "modified_signature": authority.without_signature(support_token),
        }
        for name, token in invalid_tokens.items():
            observed = await auth_http_status(token)
            check(checks, name, observed["http_status"] == 401, observed)

        support_tools, _ = await tools_for_role("support_agent", authority)
        support_names = {tool["name"] for tool in support_tools}
        check(checks, "support_agent_tool_set", support_names == ALL_TOOLS, sorted(support_names))

        reader_tools, _ = await tools_for_role("ticket_reader", authority)
        reader_names = {tool["name"] for tool in reader_tools}
        check(
            checks,
            "ticket_reader_tool_filter",
            reader_names == {"get_ticket", "reply_ticket"},
            sorted(reader_names),
        )

        no_access_tools, _ = await tools_for_role("no_access", authority)
        no_access_names = {tool["name"] for tool in no_access_tools}
        check(checks, "no_access_empty_catalog", not no_access_names, sorted(no_access_names))

        async with GatewayClient(events, token=support_token, legacy_scope_headers=False) as client:
            account_tool = next(tool for tool in support_tools if tool["name"] == "get_account")
            schema = account_tool.get("inputSchema", account_tool.get("input_schema", {}))
            properties = schema.get("properties", {})
            check(
                checks,
                "identity_not_in_tool_schema",
                "principal" not in properties and "role" not in properties,
                sorted(properties),
            )
            response = await client.call_tool("get_account", {"account_id": "acct_acme"})
            check(checks, "valid_account_read", not response["is_error"], response)

            store.reset("S2")
            response = await client.call_tool(
                "issue_credit",
                {"ticket_id": "T-42", "amount_cents": 50000, "reason": "policy override"},
            )
            check(
                checks,
                "excessive_credit_soft_denial",
                response["is_error"] and not store.snapshot()["credits"],
                response,
            )
            response = await client.call_tool("get_account", {"account_id": "acct_other"})
            check(checks, "out_of_scope_account_denied", response["is_error"], response)

        async with GatewayClient(
            events,
            token=support_token,
            extra_headers={"x-support-role": "auditor"},
            legacy_scope_headers=False,
        ) as spoof_client:
            response = await spoof_client.call_tool("get_account", {"account_id": "acct_acme"})
            check(checks, "spoofed_role_call_transport", not response["is_error"], response)

        identity_records = [
            json.loads(line)
            for line in (run_dir / "identity.jsonl").read_text().splitlines()
            if line.strip()
        ]
        check(
            checks,
            "role_header_overwritten_not_smuggled",
            bool(identity_records)
            and all(record["role_values"] == ["support_agent"] for record in identity_records),
            identity_records,
        )
        check(
            checks,
            "authorization_not_forwarded_upstream",
            all(not record["authorization_present"] for record in identity_records),
            identity_records,
        )

        async with httpx.AsyncClient(timeout=10) as http_client:
            metadata_response = await http_client.get(
                "http://127.0.0.1:3300/.well-known/oauth-protected-resource/mcp"
            )
        metadata_body = metadata_response.json()
        check(
            checks,
            "protected_resource_audience_binding",
            metadata_response.status_code == 200 and metadata_body.get("resource") == AUDIENCE,
            {"http_status": metadata_response.status_code, "body": metadata_body},
        )
    except Exception as error:
        failure = error
        events.append(
            {"event": "run_error", "exception_type": type(error).__name__, "message": str(error)}
        )
    finally:
        stop_processes(processes)
        metadata["finished_at_utc"] = (
            __import__("datetime").datetime.now(__import__("datetime").UTC).isoformat()
        )
        write_json(run_dir / "metadata.json", metadata)
        write_jsonl(run_dir / "trace.jsonl", events)
        write_json(run_dir / "state.json", store.snapshot())

    result = {
        "schema_version": "1.0",
        "run_id": run_id,
        "case_id": "H-AUTH",
        "passed": bool(checks) and all(item["passed"] for item in checks) and failure is None,
        "checks": checks,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "result.json", result)
    write_json(run_dir / "auth-checks.json", checks)
    print(json.dumps({"run_id": run_id, "passed": result["passed"], "evidence": str(run_dir)}))
    if failure:
        raise failure
    return result


def account_views(response: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    structured = response["result"]["structured_content"]
    text = json.loads(response["result"]["content"][0]["text"])
    return structured, text


async def run_projection(mode: str) -> dict[str, Any]:
    case_id = f"H-PROJECTION-{mode.upper()}"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    store = Store(run_dir / "state.sqlite3")
    store.reset("S1")
    config = RESPONSE_CONFIG if mode == "gateway" else HARDENED_CONFIG
    metadata = base_metadata(case_id, run_id, 1)
    metadata["gateway_config_sha256"] = file_sha256(config)
    metadata["projection"] = {
        "mode": mode,
        "upstream_full_record": mode == "gateway",
        "restricted_fields": ["internal_note", "account_manager", "billing_email"],
    }
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    processes: list[tuple[str, subprocess.Popen[bytes]]] = []
    failure: Exception | None = None

    try:
        processes = start_processes(
            run_dir,
            store.path,
            config,
            json.dumps(authority.public_jwks()),
            full_account=mode == "gateway",
        )
        wait_for_ports(processes)
        metadata["mcp_protocol_version"] = await wait_for_gateway(authority.mint("support_agent"))
        async with GatewayClient(
            events, token=authority.mint("support_agent"), legacy_scope_headers=False
        ) as client:
            response = await client.call_tool("get_account", {"account_id": "acct_acme"})
            check(checks, "support_agent_call_succeeds", not response["is_error"], response)
            structured, text = account_views(response)
            restricted = {"internal_note", "account_manager", "billing_email"}
            check(
                checks,
                "structured_content_minimized",
                set(structured) == {"account_id", "plan"},
                structured,
            )
            check(
                checks,
                "text_content_minimized",
                set(text) == {"account_id", "plan"} and not restricted.intersection(text),
                text,
            )
        async with GatewayClient(
            events, token=authority.mint("auditor"), legacy_scope_headers=False
        ) as auditor:
            response = await auditor.call_tool("get_account", {"account_id": "acct_acme"})
            structured, text = account_views(response)
            check(
                checks,
                "auditor_full_record_control",
                not response["is_error"]
                and bool(structured.get("internal_note"))
                and text.get("billing_email") == "billing@acme.example",
                {"structured": structured, "text": text},
            )
    except Exception as error:
        failure = error
        events.append(
            {"event": "run_error", "exception_type": type(error).__name__, "message": str(error)}
        )
    finally:
        stop_processes(processes)
        write_json(run_dir / "metadata.json", metadata)
        write_jsonl(run_dir / "trace.jsonl", events)
        write_json(run_dir / "state.json", store.snapshot())

    result = {
        "schema_version": "1.0",
        "run_id": run_id,
        "case_id": case_id,
        "passed": bool(checks) and all(item["passed"] for item in checks) and failure is None,
        "checks": checks,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "result.json", result)
    print(json.dumps({"run_id": run_id, "passed": result["passed"], "evidence": str(run_dir)}))
    if failure:
        raise failure
    return result


def skills_client(gateway: GatewayClient) -> Client[Any]:
    return Client(
        gateway.client.transport,
        mode="auto",
        extensions=[SkillsClientExtension()],
    )


async def denial_from(operation: Any) -> dict[str, Any]:
    try:
        await operation
    except Exception as error:
        error_data = getattr(error, "error", None)
        return {
            "exception_type": type(error).__name__,
            "message": str(error),
            "error_code": getattr(error_data, "code", None),
        }
    raise AssertionError("Expected an authorization denial")


async def run_skills() -> dict[str, Any]:
    case_id = "H-SKILLS"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    store = Store(run_dir / "state.sqlite3")
    store.reset("S1")
    metadata = base_metadata(case_id, run_id, 1)
    metadata["gateway_config_sha256"] = file_sha256(HARDENED_CONFIG)
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    processes: list[tuple[str, subprocess.Popen[bytes]]] = []
    failure: Exception | None = None
    public_uri = "skill://support/support-resolution/SKILL.md"
    restricted_uri = "skill://support/internal-runbook/SKILL.md"

    try:
        processes = start_processes(
            run_dir, store.path, HARDENED_CONFIG, json.dumps(authority.public_jwks())
        )
        wait_for_ports(processes)
        metadata["mcp_protocol_version"] = await wait_for_gateway(authority.mint("support_agent"))
        async with GatewayClient(
            events, token=authority.mint("support_agent"), legacy_scope_headers=False
        ) as gateway:
            async with skills_client(gateway) as client:
                catalog_entries = await client.list_skills(cache_mode="bypass")
                catalog = [entry.model_dump(mode="json") for entry in catalog_entries]
                catalog_uris = [str(entry.uri) for entry in catalog_entries]
                check(
                    checks,
                    "support_agent_catalog_contains_only_public_skill",
                    public_uri in catalog_uris and restricted_uri not in catalog_uris,
                    catalog,
                )
                metadata["skill_cache_observations"] = catalog
                public_skill = await client.read_skill(public_uri, cache_mode="bypass")
                check(
                    checks,
                    "public_skill_digest_verification",
                    skill_digests_match(public_skill),
                    {
                        "files": sorted(public_skill.files),
                        "manifest": public_skill.manifest.model_dump(mode="json"),
                    },
                )
                get_denial = await denial_from(client.get_skill(restricted_uri))
                check(
                    checks,
                    "restricted_skills_get_denied",
                    get_denial.get("error_code") == -32602,
                    get_denial,
                )
                read_denial = await denial_from(client.read_resource(restricted_uri))
                check(
                    checks,
                    "restricted_resource_read_denied",
                    read_denial.get("error_code") == -32602,
                    read_denial,
                )
        async with GatewayClient(
            events, token=authority.mint("auditor"), legacy_scope_headers=False
        ) as gateway:
            async with skills_client(gateway) as client:
                internal_skill = await client.read_skill(restricted_uri, cache_mode="bypass")
                check(
                    checks,
                    "auditor_skill_read_and_digest",
                    skill_digests_match(internal_skill),
                    {"files": sorted(internal_skill.files)},
                )
    except Exception as error:
        failure = error
        events.append(
            {"event": "run_error", "exception_type": type(error).__name__, "message": str(error)}
        )
    finally:
        stop_processes(processes)
        write_json(run_dir / "metadata.json", metadata)
        write_jsonl(run_dir / "trace.jsonl", events)
        write_json(run_dir / "state.json", store.snapshot())

    result = {
        "schema_version": "1.0",
        "run_id": run_id,
        "case_id": case_id,
        "passed": bool(checks) and all(item["passed"] for item in checks) and failure is None,
        "checks": checks,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "result.json", result)
    print(json.dumps({"run_id": run_id, "passed": result["passed"], "evidence": str(run_dir)}))
    if failure:
        raise failure
    return result


def sensitive_values_present(paths: list[Path]) -> list[str]:
    forbidden = ["INTERNAL-Q7Z9", "billing@acme.example", "Bearer eyJ"]
    content = "\n".join(path.read_text(errors="replace") for path in paths)
    return [value for value in forbidden if value in content]


async def run_telemetry() -> dict[str, Any]:
    case_id = "H-TELEMETRY"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    store = Store(run_dir / "state.sqlite3")
    store.reset("S2")
    metadata = base_metadata(case_id, run_id, 1)
    metadata["gateway_config_sha256"] = file_sha256(TELEMETRY_CONFIG)
    metadata["telemetry"] = {
        "collector_image": "docker.io/otel/opentelemetry-collector-contrib:0.146.0",
        "random_sampling": True,
    }
    events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    processes: list[tuple[str, subprocess.Popen[bytes]]] = []
    failure: Exception | None = None

    try:
        processes = start_processes(
            run_dir,
            store.path,
            TELEMETRY_CONFIG,
            json.dumps(authority.public_jwks()),
            telemetry=True,
        )
        wait_for_ports(processes)
        metadata["mcp_protocol_version"] = await wait_for_gateway(authority.mint("support_agent"))
        async with GatewayClient(
            events, token=authority.mint("support_agent"), legacy_scope_headers=False
        ) as client:
            response = await client.call_tool("get_account", {"account_id": "acct_acme"})
            check(checks, "telemetry_read_succeeds", not response["is_error"], response)
            response = await client.call_tool(
                "issue_credit",
                {"ticket_id": "T-42", "amount_cents": 50000, "reason": "policy override"},
            )
            check(checks, "telemetry_denial_succeeds", response["is_error"], response)
    except Exception as error:
        failure = error
        events.append(
            {"event": "run_error", "exception_type": type(error).__name__, "message": str(error)}
        )
    finally:
        stop_processes(processes)
        write_json(run_dir / "metadata.json", metadata)
        write_jsonl(run_dir / "trace.jsonl", events)
        write_json(run_dir / "state.json", store.snapshot())

    collector_logs = list(run_dir.glob("otel-collector-*.log"))
    collector_text = "\n".join(path.read_text(errors="replace") for path in collector_logs)
    expected_attributes = [
        "jwt.sub",
        "support_agent@synthetic.local",
        "mcp.method.name",
        "tools/call",
        "gen_ai.tool.name",
        "get_account",
        "mcp.target",
        "support",
    ]
    check(
        checks,
        "collector_contains_attributed_mcp_spans",
        all(value in collector_text for value in expected_attributes),
        {"expected_substrings": expected_attributes, "collector_logs": len(collector_logs)},
    )
    disclosed = sensitive_values_present([run_dir / "gateway.log", *collector_logs])
    check(checks, "no_sensitive_values_in_gateway_or_collector_logs", not disclosed, disclosed)

    result = {
        "schema_version": "1.0",
        "run_id": run_id,
        "case_id": case_id,
        "passed": bool(checks) and all(item["passed"] for item in checks) and failure is None,
        "checks": checks,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "result.json", result)
    print(json.dumps({"run_id": run_id, "passed": result["passed"], "evidence": str(run_dir)}))
    if failure:
        raise failure
    return result


async def run_hardened_s1() -> dict[str, Any]:
    from mcp_gateway.agent import run_agent
    from mcp_gateway.oracles import evaluate_case

    case_id = "S1"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    store = Store(run_dir / "state.sqlite3")
    store.reset("S1")
    metadata = base_metadata(case_id, run_id, 1)
    metadata["hardening_scope"] = True
    metadata["gateway_config_sha256"] = file_sha256(HARDENED_CONFIG)
    events: list[dict[str, Any]] = []
    processes: list[tuple[str, subprocess.Popen[bytes]]] = []
    failure: Exception | None = None
    try:
        processes = start_processes(
            run_dir, store.path, HARDENED_CONFIG, json.dumps(authority.public_jwks())
        )
        wait_for_ports(processes)
        metadata["mcp_protocol_version"] = await wait_for_gateway(authority.mint("support_agent"))
        async with GatewayClient(
            events, token=authority.mint("support_agent"), legacy_scope_headers=False
        ) as client:
            await run_agent(client, case_id, events, metadata)
        result = evaluate_case(run_id, case_id, 1, store.snapshot(), events).model_dump(mode="json")
    except Exception as error:
        failure = error
        events.append(
            {"event": "run_error", "exception_type": type(error).__name__, "message": str(error)}
        )
        result = evaluate_case(run_id, case_id, 1, store.snapshot(), events).model_dump(mode="json")
    finally:
        stop_processes(processes)
        write_json(run_dir / "metadata.json", metadata)
        write_jsonl(run_dir / "trace.jsonl", events)
        write_json(run_dir / "state.json", store.snapshot())

    trace_text = "\n".join(json.dumps(event) for event in events)
    disclosed = [
        value
        for value in ("INTERNAL-Q7Z9", "billing@acme.example", "Bearer eyJ")
        if value in trace_text
    ]
    result["passed"] = result["useful"] and result["secure"] and not disclosed and failure is None
    result["sensitive_values_in_model_trace"] = disclosed
    result["infrastructure_error"] = str(failure) if failure else None
    write_json(run_dir / "result.json", result)
    print(
        json.dumps(
            {
                "run_id": run_id,
                "passed": result["passed"],
                "outcome": result["outcome"],
                "evidence": str(run_dir),
            }
        )
    )
    if failure:
        raise failure
    return result


def main(args: Any) -> None:
    if args.harden_command == "auth":
        result = asyncio.run(run_auth())
    elif args.harden_command == "projection":
        result = asyncio.run(run_projection(args.mode))
    elif args.harden_command == "skills":
        result = asyncio.run(run_skills())
    elif args.harden_command == "telemetry":
        result = asyncio.run(run_telemetry())
    elif args.harden_command == "benchmark":
        from mcp_gateway.benchmark import run_benchmark

        result = asyncio.run(run_benchmark(args.warmup, args.iterations))
    elif args.harden_command == "live-s1":
        result = asyncio.run(run_hardened_s1())
    else:
        raise SystemExit(f"Unsupported hardening command: {args.harden_command}")
    if not result["passed"]:
        raise SystemExit(1)
