"""Command-line entry point.

    memtriage run --image mem.raw --out cases/host01     # run Volatility, then triage
    memtriage analyze --input samples/case-phish-c2        # triage saved Volatility JSON
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import collector, detections, loader, report


def _analyze(input_dir: Path, out_dir: Path, name: str, fail_on: str | None) -> int:
    case = loader.load_case(input_dir)
    if not case["pslist"] and not case["psscan"]:
        print(f"No process data found in {input_dir}", file=sys.stderr)
        return 2
    findings = detections.run_all(case)
    rep = report.build(case, findings, name)
    paths = report.write_all(rep, out_dir)
    print(f"Risk {rep['risk_level']} (score {rep['risk_score']}), "
          f"{len(findings)} findings, {len(rep['iocs'])} IOCs")
    for f in findings:
        print(f"  [{f.severity.upper():8}] PID {str(f.pid):<6} {f.process:<16} {f.title}")
    print("Reports: " + ", ".join(str(p) for p in paths))
    if fail_on and rep["risk_level"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        if order.index(rep["risk_level"]) >= order.index(fail_on.upper()):
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="memtriage", description="Memory forensics triage on Volatility 3")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run Volatility 3 on a memory image, then triage")
    run.add_argument("--image", required=True, help="memory image (.raw, .mem, .vmem, .dmp)")
    run.add_argument("--out", required=True, help="case folder for plugin output and reports")
    run.add_argument("--vol", help="path to vol / vol.py if not on PATH")
    run.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                     help="exit 1 when risk reaches this level (for automation)")

    ana = sub.add_parser("analyze", help="triage saved Volatility JSON output")
    ana.add_argument("--input", required=True, help="folder with windows.*.json files")
    ana.add_argument("--out", help="report folder (default: <input>/report)")
    ana.add_argument("--fail-on", choices=["low", "medium", "high", "critical"])

    args = parser.parse_args(argv)
    if args.command == "run":
        out = Path(args.out)
        status = collector.collect(args.image, out / "volatility", args.vol)
        for plugin, state in status.items():
            print(f"  {plugin:<8} {state}")
        return _analyze(out / "volatility", out / "report", Path(args.image).name, args.fail_on)
    input_dir = Path(args.input)
    return _analyze(input_dir, Path(args.out) if args.out else input_dir / "report",
                    input_dir.name, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
