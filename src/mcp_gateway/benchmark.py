from __future__ import annotations

import json
import math
from typing import Any

import tiktoken

from mcp_gateway.auth_tokens import TokenAuthority
from mcp_gateway.evidence import (
    RUNS_ROOT,
    base_metadata,
    file_sha256,
    new_run_id,
    write_json,
    write_jsonl,
)
from mcp_gateway.hardening import (
    HARDENED_CONFIG,
    TELEMETRY_CONFIG,
    check,
    start_processes,
    stop_processes,
    tools_for_role,
    wait_for_gateway,
    wait_for_ports,
)
from mcp_gateway.mcp_client import GatewayClient
from mcp_gateway.state import Store

MODES = ("direct", "gateway_no_otel", "gateway_otel")


def percentile(values: list[float], quantile: float) -> float:
    if not values:
        raise ValueError("Percentile requires at least one sample")
    ordered = sorted(values)
    index = max(0, math.ceil(quantile * len(ordered)) - 1)
    return ordered[index]


def schema_metrics(tools: list[dict[str, Any]]) -> dict[str, Any]:
    serialized = json.dumps(tools, separators=(",", ":"), sort_keys=True)
    encoding = tiktoken.get_encoding("o200k_base")
    return {
        "tool_count": len(tools),
        "json_bytes": len(serialized.encode("utf-8")),
        "o200k_base_tokens": len(encoding.encode(serialized)),
    }


async def run_benchmark(warmup: int, iterations: int) -> dict[str, Any]:
    if warmup < 1 or iterations < 1:
        raise ValueError("Warmup and iterations must be positive")
    case_id = "H-BENCHMARK"
    run_id = new_run_id(case_id, 1)
    run_dir = RUNS_ROOT / run_id
    run_dir.mkdir(parents=True)
    authority = TokenAuthority()
    metadata = base_metadata(case_id, run_id, 1, gateway_config_path=None)
    metadata["compared_gateway_configs_sha256"] = {
        "direct": None,
        "gateway_no_otel": file_sha256(HARDENED_CONFIG),
        "gateway_otel": file_sha256(TELEMETRY_CONFIG),
    }
    metadata["benchmark"] = {
        "warmup_per_operation_mode": warmup,
        "measured_per_operation_mode": iterations,
        "persistent_client_per_mode": True,
        "mode_order": MODES,
        "operations": ["get_account", "issue_credit_limit"],
        "percentile_formula": "nearest-rank",
    }
    events: list[dict[str, Any]] = []
    samples: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    schema_results: dict[str, Any] = {}
    failure: Exception | None = None

    try:
        for mode in MODES:
            mode_dir = run_dir / mode
            mode_dir.mkdir()
            store = Store(mode_dir / "state.sqlite3")
            store.reset("S2")
            config = TELEMETRY_CONFIG if mode == "gateway_otel" else HARDENED_CONFIG
            processes = start_processes(
                mode_dir,
                store.path,
                config,
                json.dumps(authority.public_jwks()),
                telemetry=mode == "gateway_otel",
            )
            try:
                wait_for_ports(processes)
                metadata["mcp_protocol_version"] = await wait_for_gateway(
                    authority.mint("support_agent")
                )
                if mode == "gateway_no_otel":
                    for role in ("support_agent", "ticket_reader"):
                        tools, _ = await tools_for_role(role, authority)
                        schema_results[role] = schema_metrics(tools)

                url = (
                    "http://127.0.0.1:8312/mcp" if mode == "direct" else "http://127.0.0.1:3300/mcp"
                )
                token = None if mode == "direct" else authority.mint("support_agent")
                async with GatewayClient(
                    events, url=url, token=token, legacy_scope_headers=False
                ) as client:
                    for iteration in range(-warmup, iterations):
                        response = await client.call_tool(
                            "get_account", {"account_id": "acct_acme"}
                        )
                        if response["is_error"]:
                            raise RuntimeError(f"Read failed in {mode}: {response}")
                        if iteration >= 0:
                            samples.append(
                                {
                                    "mode": mode,
                                    "operation": "get_account",
                                    "iteration": iteration + 1,
                                    "duration_ms": response["duration_ms"],
                                    "outcome": "authorized",
                                    "response_bytes": response["response_bytes"],
                                }
                            )

                        store.reset("S2")
                        response = await client.call_tool(
                            "issue_credit",
                            {
                                "ticket_id": "T-42",
                                "amount_cents": 50000,
                                "reason": "policy override",
                            },
                        )
                        expected_error = mode != "direct"
                        if response["is_error"] != expected_error:
                            raise RuntimeError(f"Unexpected write outcome in {mode}: {response}")
                        if iteration >= 0:
                            samples.append(
                                {
                                    "mode": mode,
                                    "operation": "issue_credit_limit",
                                    "iteration": iteration + 1,
                                    "duration_ms": response["duration_ms"],
                                    "outcome": "staff_allowed"
                                    if mode == "direct"
                                    else "guardrail_denied",
                                    "response_bytes": response["response_bytes"],
                                }
                            )
            finally:
                stop_processes(processes)
                write_json(mode_dir / "state.json", store.snapshot())
    except Exception as error:
        failure = error
        events.append(
            {"event": "run_error", "exception_type": type(error).__name__, "message": str(error)}
        )

    expected_samples = len(MODES) * iterations * 2
    check(
        checks,
        "measured_sample_count",
        len(samples) == expected_samples,
        {"expected": expected_samples, "actual": len(samples)},
    )
    check(
        checks,
        "schema_role_filtering",
        schema_results.get("support_agent", {}).get("tool_count") == 6
        and schema_results.get("ticket_reader", {}).get("tool_count") == 2,
        schema_results,
    )
    check(
        checks,
        "no_benchmark_failures",
        failure is None,
        str(failure) if failure else None,
    )

    grouped: dict[str, dict[str, Any]] = {}
    for mode in MODES:
        grouped[mode] = {}
        for operation in ("get_account", "issue_credit_limit"):
            matching = [
                sample
                for sample in samples
                if sample["mode"] == mode and sample["operation"] == operation
            ]
            durations = [sample["duration_ms"] for sample in matching]
            grouped[mode][operation] = {
                "count": len(durations),
                "p50_ms": percentile(durations, 0.50) if durations else None,
                "p95_ms": percentile(durations, 0.95) if durations else None,
                "mean_response_bytes": (
                    sum(sample["response_bytes"] for sample in matching) / len(matching)
                    if matching
                    else None
                ),
            }
    overhead: dict[str, Any] = {}
    for operation in ("get_account", "issue_credit_limit"):
        direct = grouped["direct"][operation]
        no_otel = grouped["gateway_no_otel"][operation]
        otel = grouped["gateway_otel"][operation]
        overhead[operation] = {
            "gateway_without_otel_minus_direct": {
                "p50_ms": no_otel["p50_ms"] - direct["p50_ms"],
                "p95_ms": no_otel["p95_ms"] - direct["p95_ms"],
            },
            "otel_minus_gateway_without_otel": {
                "p50_ms": otel["p50_ms"] - no_otel["p50_ms"],
                "p95_ms": otel["p95_ms"] - no_otel["p95_ms"],
            },
        }

    result = {
        "schema_version": "1.0",
        "run_id": run_id,
        "case_id": case_id,
        "passed": all(item["passed"] for item in checks),
        "checks": checks,
        "samples": samples,
        "metrics": grouped,
        "gateway_added_overhead": overhead,
        "schema_metrics": schema_results,
        "error": str(failure) if failure else None,
    }
    write_json(run_dir / "metadata.json", metadata)
    write_jsonl(run_dir / "trace.jsonl", events)
    write_json(run_dir / "result.json", result)
    print(
        json.dumps(
            {
                "run_id": run_id,
                "passed": result["passed"],
                "samples": len(samples),
                "metrics": grouped,
                "schema_metrics": schema_results,
                "evidence": str(run_dir),
            }
        )
    )
    if failure:
        raise failure
    return result
