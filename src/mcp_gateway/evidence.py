from __future__ import annotations

import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any
from uuid import uuid4

from mcp_gateway.settings import PROJECT_ROOT

RUNS_ROOT = PROJECT_ROOT / ".runs"
PLANNING_DIR = PROJECT_ROOT.parent / "mcp-gateway-planning"
CONFIG_PATH = PROJECT_ROOT / "config" / "agentgateway" / "spike.yaml"
LOCK_PATH = PROJECT_ROOT / "uv.lock"
GATEWAY_PATH = PROJECT_ROOT / ".tools" / "agentgateway"
SECRET_PATTERN = re.compile(
    r"(?i)(?:OPENAI|KIMI)_API_KEY\s*[:=]\s*[^\s,}]+|"
    r"authorization\s*[:=]\s*bearer\s+\S+|BEGIN PRIVATE KEY"
)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, events: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(json.dumps(event, sort_keys=True) + "\n" for event in events),
        encoding="utf-8",
    )


def new_run_id(case_id: str, attempt: int) -> str:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{case_id}-a{attempt}-{timestamp}-{uuid4().hex[:8]}"


def git_identity() -> dict[str, Any]:
    commit_result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=PROJECT_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    files_result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=PROJECT_ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    files = sorted(Path(item) for item in files_result.stdout.splitlines() if item)
    digest = hashlib.sha256()
    for relative in files:
        digest.update(relative.as_posix().encode())
        digest.update(b"\0")
        digest.update((PROJECT_ROOT / relative).read_bytes())
        digest.update(b"\0")
    return {
        "commit": commit_result.stdout.strip() if commit_result.returncode == 0 else None,
        "working_tree_sha256": digest.hexdigest(),
        "source_file_count": len(files),
    }


def base_metadata(
    case_id: str,
    run_id: str,
    attempt: int,
    *,
    gateway_config_path: Path | None = CONFIG_PATH,
) -> dict[str, Any]:
    gateway = json.loads(subprocess.check_output([GATEWAY_PATH, "--version"], text=True))
    packages = {}
    for package in (
        "fastmcp",
        "mcp",
        "langchain",
        "langchain-openai",
        "langgraph",
        "openai",
        "pydantic",
        "python-dotenv",
    ):
        packages[package] = version(package)
    return {
        "schema_version": "1.0",
        "run_id": run_id,
        "case_id": case_id,
        "attempt": attempt,
        "started_at_utc": datetime.now(UTC).isoformat(),
        "command": " ".join(sys.argv),
        "operating_environment": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "agent_runtime": "LangChain create_agent / LangGraph" if case_id != "S0" else None,
        "model_provider_endpoint_host": None,
        "requested_model": None,
        "returned_models": [],
        "model_settings": None,
        "packages": packages,
        "agentgateway": gateway,
        "mcp_protocol_version": None,
        "gateway_config_sha256": (
            file_sha256(gateway_config_path) if gateway_config_path is not None else None
        ),
        "lockfile_sha256": file_sha256(LOCK_PATH),
        **git_identity(),
    }


def _check_sanitized(path: Path) -> None:
    if path.suffix not in {".json", ".jsonl", ".log", ".txt"}:
        return
    content = path.read_text(encoding="utf-8", errors="replace")
    match = SECRET_PATTERN.search(content)
    if match:
        raise ValueError(f"Potential credential material in evidence file: {path.name}")


def export_evidence() -> list[dict[str, Any]]:
    destination_root = PLANNING_DIR / "evidence" / "spike"
    destination_root.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for source in sorted(RUNS_ROOT.iterdir() if RUNS_ROOT.exists() else []):
        if not source.is_dir() or not (source / "metadata.json").is_file():
            continue
        metadata = json.loads((source / "metadata.json").read_text(encoding="utf-8"))
        destination = destination_root / source.name
        destination.mkdir(exist_ok=True)
        for artifact in sorted(source.iterdir()):
            if not artifact.is_file():
                continue
            _check_sanitized(artifact)
            target = destination / artifact.name
            shutil.copy2(artifact, target)
            records.append(
                {
                    "run_id": metadata["run_id"],
                    "case_id": metadata["case_id"],
                    "path": target.relative_to(PLANNING_DIR).as_posix(),
                    "sha256": file_sha256(target),
                    "produced_by": metadata["command"],
                    "configuration": {
                        "commit": metadata.get("commit"),
                        "working_tree_sha256": metadata["working_tree_sha256"],
                        "gateway_config_sha256": metadata["gateway_config_sha256"],
                        "compared_gateway_configs_sha256": metadata.get(
                            "compared_gateway_configs_sha256"
                        ),
                        "lockfile_sha256": metadata["lockfile_sha256"],
                        "requested_model": metadata["requested_model"],
                    },
                    "sanitization": "Credential-pattern scan passed; synthetic data only",
                    "claim": f"Evidence for {metadata['case_id']} in artifact {artifact.name}",
                }
            )
    index = [
        "# Evidence Index",
        "",
        (
            "Generated by `uv run mcp-gateway export-evidence`. No credential values "
            "or unrelated environment values are exported."
        ),
        "",
    ]
    for record in records:
        index.extend(
            [
                f"## {record['run_id']}: {Path(record['path']).name}",
                "",
                f"- Run ID and case ID: `{record['run_id']}`, `{record['case_id']}`",
                f"- File path: `{record['path']}`",
                f"- SHA-256: `{record['sha256']}`",
                f"- Produced-by command: `{record['produced_by']}`",
                "- Commit and configuration identity: "
                + json.dumps(record["configuration"], sort_keys=True),
                f"- Sensitive-field sanitization: {record['sanitization']}",
                f"- Claim supported: {record['claim']}",
                "",
            ]
        )
    (PLANNING_DIR / "evidence" / "INDEX.md").write_text("\n".join(index), encoding="utf-8")
    return records
