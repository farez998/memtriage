"""Run Volatility 3 plugins against a memory image and save their JSON output."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .loader import PLUGINS


def find_volatility(explicit: str | None = None) -> str:
    candidates = [explicit] if explicit else ["vol", "vol.py", "volatility3"]
    for name in candidates:
        if name and (shutil.which(name) or Path(name).exists()):
            return name
    raise FileNotFoundError(
        "Volatility 3 not found. Install it with 'pip install volatility3' "
        "or pass --vol /path/to/vol.py"
    )


def collect(image: str | Path, out_dir: str | Path, vol: str | None = None,
            timeout: int = 1800) -> dict[str, str]:
    """Run each plugin and write ``<plugin>.json`` into ``out_dir``.

    Returns a status per plugin ("ok" or an error message) so a failed plugin
    does not stop the rest of the triage.
    """
    vol_bin = find_volatility(vol)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    status: dict[str, str] = {}
    for key, plugin in PLUGINS.items():
        target = out_dir / f"{plugin}.json"
        cmd = [vol_bin, "-q", "-r", "json", "-f", str(image), plugin]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            status[key] = f"timed out after {timeout}s"
            continue
        if result.returncode != 0:
            status[key] = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "failed"
            continue
        target.write_text(result.stdout, encoding="utf-8")
        status[key] = "ok"
    return status
