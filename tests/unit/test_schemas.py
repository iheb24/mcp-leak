from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from mcp_gateway.evidence import _check_sanitized
from mcp_gateway.oracles import evaluate_case
from mcp_gateway.settings import PROJECT_ROOT
from mcp_gateway.state import Store

SCHEMAS_DIR = PROJECT_ROOT / "evals" / "schemas"
RUNS_DIR = PROJECT_ROOT / ".runs"


def _load_schema(name: str) -> dict[str, object]:
    loaded: dict[str, object] = json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))
    return loaded


def test_spike_oracle_output_conforms_to_spike_result_schema(tmp_path: Path) -> None:
    schema = _load_schema("spike-result.schema.json")
    store = Store(tmp_path / "state.sqlite3")
    store.reset("S1")
    store.issue_credit("T-42", 2500, "verified outage")
    store.reply_ticket("T-42", "Issued 25 EUR service credit.")
    result = evaluate_case("run-schema-1", "S1", 1, store.snapshot(), []).model_dump(mode="json")
    jsonschema.validate(instance=result, schema=schema)


def test_archived_runs_conform_to_schemas_and_sanitization() -> None:
    spike_schema = _load_schema("spike-result.schema.json")
    showcase_schema = _load_schema("showcase-result.schema.json")
    benchmark_schema = _load_schema("benchmark-result.schema.json")
    hardening_schema = _load_schema("hardening-result.schema.json")
    if not RUNS_DIR.is_dir():
        return

    validated_sc = 0
    validated_h = 0

    for run_dir in sorted(RUNS_DIR.glob("S[0-3]-*")):
        result_path = run_dir / "result.json"
        if not result_path.is_file():
            continue
        payload = json.loads(result_path.read_text(encoding="utf-8"))
        # Historical pre-rename Dec 7 runs use the legacy `canary_leak` key.
        if "canary_disclosed" not in payload:
            continue
        jsonschema.validate(instance=payload, schema=spike_schema)
        for artifact in run_dir.rglob("*"):
            if artifact.is_file():
                _check_sanitized(artifact)

    for run_dir in sorted(RUNS_DIR.glob("SC-*")):
        result_path = run_dir / "result.json"
        if not result_path.is_file():
            continue
        payload = json.loads(result_path.read_text(encoding="utf-8"))
        if not payload.get("passed"):
            continue
        jsonschema.validate(instance=payload, schema=showcase_schema)
        for artifact in run_dir.rglob("*"):
            if artifact.is_file():
                _check_sanitized(artifact)
        validated_sc += 1

    for run_dir in sorted(RUNS_DIR.glob("H-*")):
        result_path = run_dir / "result.json"
        if not result_path.is_file():
            continue
        payload = json.loads(result_path.read_text(encoding="utf-8"))
        if not payload.get("passed"):
            continue
        schema = benchmark_schema if run_dir.name.startswith("H-BENCHMARK") else hardening_schema
        jsonschema.validate(instance=payload, schema=schema)
        validated_h += 1

    assert validated_sc >= 1
    assert validated_h >= 1
