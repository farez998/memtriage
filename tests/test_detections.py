import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "samples"))

import make_sample  # noqa: E402
from memtriage import detections, loader, report  # noqa: E402


def sample_case():
    return {"pslist": make_sample.pslist, "psscan": make_sample.psscan,
            "cmdline": make_sample.cmdline, "dlllist": make_sample.dlllist,
            "malfind": make_sample.malfind, "netscan": make_sample.netscan}


def empty_case(**tables):
    case = {k: [] for k in loader.PLUGINS}
    case.update(tables)
    return case


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.findings = detections.run_all(sample_case())
        self.by_rule = {}
        for f in self.findings:
            self.by_rule.setdefault(f.rule, []).append(f)

    def test_hidden_process_found_and_exited_ignored(self):
        pids = [f.pid for f in self.by_rule["hidden_process"]]
        self.assertEqual(pids, [4800])  # 4555 exited, so it is not flagged

    def test_office_spawning_shell(self):
        self.assertEqual([f.pid for f in self.by_rule["office_spawns_shell"]], [4388])

    def test_encoded_powershell_is_decoded(self):
        f = self.by_rule["powershell_abuse"][0]
        self.assertIn("DownloadString", f.evidence)
        self.assertIn("http://203.0.113.45/stage2.ps1", f.iocs)
        self.assertIn("T1027", f.techniques)

    def test_credential_dumping(self):
        f = self.by_rule["credential_dumping"][0]
        self.assertEqual((f.pid, f.severity), (4512, "critical"))

    def test_masquerading_svchost_only_fake_one(self):
        self.assertEqual([f.pid for f in self.by_rule["masquerading"]], [4620])

    def test_injection_mz_is_critical_and_browser_jit_is_low(self):
        sev = {f.pid: f.severity for f in self.by_rule["injected_code"]}
        self.assertEqual(sev, {4700: "critical", 3020: "low"})

    def test_network_flags_c2_but_not_browser(self):
        pids = sorted(f.pid for f in self.by_rule["suspicious_network"])
        self.assertEqual(pids, [4388, 4700])

    def test_clean_host_has_no_findings(self):
        clean = empty_case(pslist=make_sample.pslist[:9], psscan=make_sample.pslist[:9],
                           dlllist=make_sample.dlllist[:2])
        self.assertEqual(detections.run_all(clean), [])

    def test_decode_powershell_handles_garbage(self):
        self.assertIsNone(detections.decode_powershell("powershell -enc !!!notbase64"))
        enc = base64.b64encode("whoami".encode("utf-16-le")).decode()
        self.assertEqual(detections.decode_powershell(f"powershell -enc {enc}"), "whoami")


class LoaderAndReportTests(unittest.TestCase):
    def test_loader_flattens_children(self):
        with tempfile.TemporaryDirectory() as tmp:
            nested = [{"PID": 1, "__children": [{"PID": 2, "__children": []}]}]
            Path(tmp, "windows.pslist.json").write_text(json.dumps(nested))
            case = loader.load_case(tmp)
            self.assertEqual([r["PID"] for r in case["pslist"]], [1, 2])
            self.assertEqual(case["malfind"], [])  # missing plugin file is fine

    def test_report_risk_and_tree(self):
        case = sample_case()
        rep = report.build(case, detections.run_all(case), "test")
        self.assertEqual(rep["risk_level"], "CRITICAL")
        self.assertTrue(any("powershell.exe (4388)  <-- HIGH" in line for line in rep["process_tree"]))
        self.assertIn("T1003.001", [t["id"] for t in rep["techniques"]])

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("pslist", "psscan", "cmdline", "dlllist", "malfind", "netscan"):
                Path(tmp, f"windows.{name}.json").write_text(json.dumps(getattr(make_sample, name)))
            result = subprocess.run(
                [sys.executable, "-m", "memtriage", "analyze", "--input", tmp, "--fail-on", "high"],
                cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)  # CRITICAL >= high
            for f in ("report.md", "report.html", "report.json", "iocs.csv"):
                self.assertTrue(Path(tmp, "report", f).exists())


if __name__ == "__main__":
    unittest.main()
