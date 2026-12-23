import json
import platform
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATEWAY = ROOT / ".tools" / "agentgateway"


def main() -> None:
    if sys.version_info < (3, 13) or sys.version_info >= (3, 14):
        raise SystemExit(f"Unsupported Python: {sys.version}")
    if not GATEWAY.is_file():
        raise SystemExit("Run ./scripts/install_agentgateway.sh first")

    gateway = json.loads(subprocess.check_output([GATEWAY, "--version"], text=True))
    if gateway.get("version") != "1.8.1":
        raise SystemExit(f"Unexpected agentgateway version: {gateway.get('version')}")

    result = {
        "python": platform.python_version(),
        "fastmcp": version("fastmcp"),
        "mcp": version("mcp"),
        "openai": version("openai"),
        "pydantic": version("pydantic"),
        "agentgateway": gateway,
        "live_credentials_required_for_offline_checks": False,
    }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
