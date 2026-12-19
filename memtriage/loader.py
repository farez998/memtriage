"""Load Volatility 3 JSON output (``vol -r json``) into flat lists of rows.

Volatility's JSON renderer nests child rows under ``__children`` (for example
in ``windows.pstree``). Every plugin output is flattened so detections can
treat each plugin as a simple table.
"""

from __future__ import annotations

import json
from pathlib import Path

# Plugin name -> file name stem written by the collector.
PLUGINS = {
    "pslist": "windows.pslist",
    "psscan": "windows.psscan",
    "cmdline": "windows.cmdline",
    "malfind": "windows.malfind",
    "netscan": "windows.netscan",
    "dlllist": "windows.dlllist",
}


def _flatten(rows: list[dict]) -> list[dict]:
    out: list[dict] = []
    for row in rows:
        children = row.get("__children") or []
        out.append({k: v for k, v in row.items() if k != "__children"})
        out.extend(_flatten(children))
    return out


def load_plugin(path: Path) -> list[dict]:
    """Read one plugin's JSON file. A missing file is treated as no rows."""
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):  # some wrappers store rows under a key
        data = data.get("rows", [])
    return _flatten(data)


def load_case(case_dir: str | Path) -> dict[str, list[dict]]:
    """Load every known plugin output from a case directory."""
    case_dir = Path(case_dir)
    return {key: load_plugin(case_dir / f"{stem}.json") for key, stem in PLUGINS.items()}
