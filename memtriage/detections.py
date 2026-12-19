"""Detection rules that turn Volatility plugin output into triage findings.

Each rule is a small function that takes the loaded case and returns a list of
``Finding`` objects. Rules are deliberately transparent heuristics: an analyst
should be able to read a rule and know exactly why something was flagged.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field

SEVERITY_SCORE = {"critical": 40, "high": 25, "medium": 10, "low": 5}

SYSTEM_PROCESSES = {
    # name: (expected parent names, expected path fragment)
    "lsass.exe": ({"wininit.exe"}, r"\windows\system32\lsass.exe"),
    "services.exe": ({"wininit.exe"}, r"\windows\system32\services.exe"),
    "svchost.exe": ({"services.exe", "svchost.exe"}, r"\windows\system32\svchost.exe"),
    "csrss.exe": ({"smss.exe"}, r"\windows\system32\csrss.exe"),
    "winlogon.exe": ({"smss.exe"}, r"\windows\system32\winlogon.exe"),
    "explorer.exe": ({"userinit.exe"}, r"\windows\explorer.exe"),
}

OFFICE_AND_BROWSERS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
    "acrord32.exe", "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
}
SHELLS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
USER_WRITABLE = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\")
NO_NETWORK_EXPECTED = {
    "notepad.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "powershell.exe",
    "cmd.exe", "wscript.exe", "cscript.exe", "calc.exe", "winword.exe", "excel.exe",
}
JIT_PROCESSES = {"chrome.exe", "msedge.exe", "firefox.exe", "teams.exe", "slack.exe", "code.exe"}
SUSPICIOUS_PORTS = {4444, 1337, 31337, 8443, 6666, 6667, 9001, 5555}

POWERSHELL_PATTERNS = [
    (re.compile(r"\s-(e|en|enc|encodedcommand)\s", re.I), "encoded command"),
    (re.compile(r"-w(indowstyle)?\s+hidden", re.I), "hidden window"),
    (re.compile(r"\b(iex|invoke-expression)\b", re.I), "Invoke-Expression"),
    (re.compile(r"downloadstring|downloadfile|invoke-webrequest|net\.webclient", re.I), "download cradle"),
    (re.compile(r"frombase64string", re.I), "base64 decoding"),
    (re.compile(r"-nop\b|-noprofile", re.I), "no profile"),
    (re.compile(r"bypass", re.I), "execution policy bypass"),
]
LOLBIN_PATTERNS = [
    (re.compile(r"certutil(\.exe)?\s+.*-urlcache", re.I), "certutil download", "T1105"),
    (re.compile(r"mshta(\.exe)?\s+https?://", re.I), "mshta remote script", "T1218"),
    (re.compile(r"regsvr32(\.exe)?\s+.*/i:https?://", re.I), "regsvr32 remote scriptlet", "T1218"),
    (re.compile(r"bitsadmin(\.exe)?\s+.*/transfer", re.I), "bitsadmin download", "T1105"),
    (re.compile(r"rundll32(\.exe)?\s+.*javascript:", re.I), "rundll32 javascript", "T1218"),
]
CRED_DUMP_PATTERNS = [
    re.compile(r"comsvcs(\.dll)?[, ]+#?minidump", re.I),
    re.compile(r"sekurlsa::", re.I),
    re.compile(r"procdump(64)?(\.exe)?\s+.*lsass", re.I),
    re.compile(r"mimikatz", re.I),
]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
URL_RE = re.compile(r"https?://[^\s'\"\)]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    pid: int | None
    process: str
    techniques: list[str]
    evidence: str
    iocs: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return SEVERITY_SCORE[self.severity]


# --------------------------------------------------------------------------- helpers

def _name(row: dict) -> str:
    return str(row.get("ImageFileName") or row.get("Process") or "").lower()


def _pid(row: dict) -> int | None:
    pid = row.get("PID")
    return int(pid) if pid is not None else None


def _process_index(case: dict) -> dict[int, dict]:
    return {_pid(r): r for r in case["pslist"] + case["psscan"] if _pid(r) is not None}


def _cmdlines(case: dict) -> dict[int, str]:
    return {_pid(r): str(r.get("Args") or "") for r in case["cmdline"] if _pid(r) is not None}


def _image_paths(case: dict) -> dict[int, str]:
    """The first DLL listed for a process is its main executable."""
    paths: dict[int, str] = {}
    for row in case["dlllist"]:
        pid = _pid(row)
        if pid is not None and pid not in paths and row.get("Path"):
            paths[pid] = str(row["Path"])
    return paths


def _is_external(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(addr in net for net in DOC_NETS):
        return True  # RFC 5737 documentation ranges stand in for internet IPs in samples
    return not (addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_link_local)


def decode_powershell(cmd: str) -> str | None:
    """Decode a PowerShell -EncodedCommand payload (UTF-16LE base64)."""
    match = re.search(r"\s-(?:e|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})", cmd, re.I)
    if not match:
        return None
    try:
        return base64.b64decode(match.group(1)).decode("utf-16-le", errors="replace")
    except (ValueError, base64.binascii.Error):
        return None


# --------------------------------------------------------------------------- rules

def hidden_processes(case: dict) -> list[Finding]:
    """Processes found by pool scanning (psscan) but missing from the active list."""
    listed = {_pid(r) for r in case["pslist"]}
    findings = []
    for row in case["psscan"]:
        pid = _pid(row)
        if pid in listed or row.get("ExitTime"):
            continue  # exited processes legitimately drop off pslist
        findings.append(Finding(
            "hidden_process", "Process hidden from the active process list (possible DKOM rootkit)",
            "critical", pid, _name(row), ["T1014"],
            f"{_name(row)} (PID {pid}) found by psscan but not by pslist and has no exit time",
        ))
    return findings


def suspicious_parent_child(case: dict) -> list[Finding]:
    procs = _process_index(case)
    findings = []
    for row in case["pslist"]:
        parent = procs.get(_pid({"PID": row.get("PPID")}))
        if not parent:
            continue
        child, par = _name(row), _name(parent)
        if par in OFFICE_AND_BROWSERS and child in SHELLS:
            findings.append(Finding(
                "office_spawns_shell", f"{par} spawned {child}", "high", _pid(row), child,
                ["T1204.002", "T1059"],
                f"{par} (PID {_pid(parent)}) -> {child} (PID {_pid(row)}); document or browser "
                "launching a shell is a common phishing execution chain",
            ))
    return findings


def masquerading(case: dict) -> list[Finding]:
    procs = _process_index(case)
    paths = _image_paths(case)
    findings = []
    seen_lsass = [r for r in case["pslist"] if _name(r) == "lsass.exe"]
    for row in case["pslist"]:
        name = _name(row)
        if name not in SYSTEM_PROCESSES:
            continue
        parents, expected_path = SYSTEM_PROCESSES[name]
        parent = procs.get(_pid({"PID": row.get("PPID")}))
        parent_name = _name(parent) if parent else "<exited>"
        raw_path = paths.get(_pid(row), "")
        path = raw_path.lower()
        reasons = []
        if parent and parent_name not in parents and name != "explorer.exe":
            reasons.append(f"unexpected parent {parent_name}")
        if path and not path.endswith(expected_path):
            reasons.append(f"unexpected path {raw_path}")
        if name == "lsass.exe" and len(seen_lsass) > 1:
            reasons.append(f"{len(seen_lsass)} lsass.exe processes running")
        if reasons:
            findings.append(Finding(
                "masquerading", f"System process name used by a suspicious process: {name}",
                "high", _pid(row), name, ["T1036.005"], "; ".join(reasons),
                [raw_path] if raw_path else [],
            ))
    return findings


def powershell_abuse(case: dict) -> list[Finding]:
    findings = []
    for pid, cmd in _cmdlines(case).items():
        if "powershell" not in cmd.lower() and "pwsh" not in cmd.lower():
            continue
        decoded = decode_powershell(cmd)
        scan = f" {cmd} {decoded or ''} "
        hits = [label for rx, label in POWERSHELL_PATTERNS if rx.search(scan)]
        if not hits:
            continue
        text = decoded or cmd
        iocs = URL_RE.findall(text) + [ip for ip in IP_RE.findall(text) if _is_external(ip)]
        evidence = f"Indicators: {', '.join(hits)}"
        if decoded:
            evidence += f"\nDecoded payload: {decoded.strip()}"
        severity = "high" if decoded or len(hits) >= 3 else "medium"
        techniques = ["T1059.001"] + (["T1027"] if decoded else []) + (["T1105"] if iocs else [])
        findings.append(Finding(
            "powershell_abuse", "Suspicious PowerShell command line", severity, pid,
            "powershell.exe", techniques, evidence, sorted(set(iocs)),
        ))
    return findings


def lolbin_abuse(case: dict) -> list[Finding]:
    findings = []
    for pid, cmd in _cmdlines(case).items():
        for rx, label, tid in LOLBIN_PATTERNS:
            if rx.search(cmd):
                findings.append(Finding(
                    "lolbin", f"Living-off-the-land binary abuse: {label}", "high", pid,
                    cmd.split()[0].split("\\")[-1].lower() if cmd else "", [tid], cmd,
                    URL_RE.findall(cmd),
                ))
    return findings


def credential_dumping(case: dict) -> list[Finding]:
    findings = []
    for pid, cmd in _cmdlines(case).items():
        if any(rx.search(cmd) for rx in CRED_DUMP_PATTERNS):
            findings.append(Finding(
                "credential_dumping", "LSASS credential dumping command", "critical", pid,
                cmd.split()[0].split("\\")[-1].lower() if cmd else "", ["T1003.001"], cmd,
            ))
    return findings


def user_writable_execution(case: dict) -> list[Finding]:
    findings = []
    paths = _image_paths(case)
    for row in case["pslist"]:
        path = paths.get(_pid(row), "")
        if path.lower().endswith(".exe") and any(frag in path.lower() for frag in USER_WRITABLE):
            findings.append(Finding(
                "user_writable_exec", "Executable running from a user-writable folder", "medium",
                _pid(row), _name(row), ["T1204.002"], path, [path],
            ))
    for row in case["dlllist"]:
        path = str(row.get("Path") or "")
        if path.lower().endswith(".dll") and any(frag in path.lower() for frag in USER_WRITABLE):
            findings.append(Finding(
                "user_writable_dll", "DLL loaded from a user-writable folder", "medium",
                _pid(row), _name(row), ["T1574.002"], path, [path],
            ))
    return findings


def injected_code(case: dict) -> list[Finding]:
    findings = []
    for row in case["malfind"]:
        protection = str(row.get("Protection") or "")
        hexdump = str(row.get("Hexdump") or "").replace(" ", "").lower()
        has_mz = "4d5a" in hexdump[:8]
        if "EXECUTE_READWRITE" not in protection.upper():
            continue
        severity = "critical" if has_mz else "high"
        detail = f"{protection} private region at {row.get('Start VPN')}"
        if has_mz:
            detail += " starts with an MZ header (a full PE file mapped into memory)"
        elif _name(row) in JIT_PROCESSES:
            severity = "low"  # browsers and Electron apps use RWX memory for JIT compilers
            detail += "; likely JIT-compiled code, review only if other findings involve this process"
        findings.append(Finding(
            "injected_code", "Injected executable memory", severity, _pid(row), _name(row),
            ["T1055"], detail,
        ))
    return findings


def suspicious_network(case: dict) -> list[Finding]:
    procs = _process_index(case)
    findings = []
    for row in case["netscan"]:
        remote = str(row.get("ForeignAddr") or "")
        if not _is_external(remote):
            continue
        pid = _pid(row)
        owner = str(row.get("Owner") or _name(procs.get(pid, {}))).lower()
        port = int(row.get("ForeignPort") or 0)
        reasons = []
        if owner in NO_NETWORK_EXPECTED:
            reasons.append(f"{owner} should not normally talk to the internet")
        if port in SUSPICIOUS_PORTS:
            reasons.append(f"remote port {port} is common for C2 frameworks")
        if not reasons:
            continue
        findings.append(Finding(
            "suspicious_network", "Suspicious outbound connection", "high", pid, owner,
            ["T1071"], f"{row.get('Proto')} {row.get('LocalAddr')}:{row.get('LocalPort')} -> "
            f"{remote}:{port} ({row.get('State')}); " + "; ".join(reasons),
            [f"{remote}:{port}"],
        ))
    return findings


RULES = [
    hidden_processes,
    suspicious_parent_child,
    masquerading,
    powershell_abuse,
    lolbin_abuse,
    credential_dumping,
    user_writable_execution,
    injected_code,
    suspicious_network,
]


def run_all(case: dict) -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule(case))
    return sorted(findings, key=lambda f: (-f.score, f.pid or 0))
