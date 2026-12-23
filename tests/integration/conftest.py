from __future__ import annotations

import shutil
import subprocess

import pytest


@pytest.fixture
def require_podman() -> None:
    if shutil.which("podman") is None:
        pytest.skip("Podman runtime is unavailable")
    completed = subprocess.run(
        ["podman", "info"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if completed.returncode != 0:
        combined = f"{completed.stdout}\n{completed.stderr}".lower()
        if "operation not permitted" not in combined:
            pytest.skip("Podman runtime is unavailable")
