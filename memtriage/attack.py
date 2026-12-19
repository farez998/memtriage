"""MITRE ATT&CK techniques used by the detections, with IR playbook steps.

Each technique carries short, practical containment and investigation steps
so the report reads like the start of an incident response playbook rather
than a list of alerts.
"""

TECHNIQUES = {
    "T1055": {
        "name": "Process Injection",
        "tactic": "Defense Evasion / Privilege Escalation",
        "playbook": [
            "Isolate the host from the network (EDR containment) before rebooting, to keep volatile evidence",
            "Dump the injected memory regions (vol windows.malfind --dump) and hash them for threat intel lookups",
            "Identify the injecting process and its parent to find the initial execution point",
        ],
    },
    "T1014": {
        "name": "Rootkit",
        "tactic": "Defense Evasion",
        "playbook": [
            "Treat the host as fully compromised; do not trust live-response tools on it",
            "Compare pslist and psscan results and dump the hidden process for analysis",
            "Plan for reimaging rather than cleaning",
        ],
    },
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "playbook": [
            "Decode the PowerShell command line and extract URLs, IPs and dropped file paths as IOCs",
            "Pull PowerShell Script Block (4104) and Module (4103) logs for the same time window",
            "Search the fleet for the same command line or parent process pattern",
        ],
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "playbook": [
            "Review the full command line and the parent process that launched it",
            "Check whether the same interpreter chain appears on other hosts",
        ],
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "playbook": [
            "Decode or deobfuscate the content and record the clear-text payload in the case notes",
        ],
    },
    "T1204.002": {
        "name": "User Execution: Malicious File",
        "tactic": "Execution",
        "playbook": [
            "Identify the document or file the user opened and quarantine it from mail and file shares",
            "Find other recipients of the same phishing email and purge it from their mailboxes",
            "Reset the affected user's credentials and review recent sign-ins",
        ],
    },
    "T1036.005": {
        "name": "Masquerading: Match Legitimate Name or Location",
        "tactic": "Defense Evasion",
        "playbook": [
            "Verify the binary path and signature of the process that uses a system name",
            "Hash the file and check it against threat intelligence",
        ],
    },
    "T1218": {
        "name": "System Binary Proxy Execution",
        "tactic": "Defense Evasion",
        "playbook": [
            "Review what the signed system binary loaded or downloaded",
            "Add detection rules for the same LOLBin usage pattern",
        ],
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "playbook": [
            "Block the download URL and domain at the proxy and DNS layer",
            "Recover the downloaded file from disk or memory and hash it",
        ],
    },
    "T1071": {
        "name": "Application Layer Protocol (C2)",
        "tactic": "Command and Control",
        "playbook": [
            "Block the remote IP and port at the firewall and search network logs for other internal hosts talking to it",
            "Capture traffic to the remote endpoint if the host is still online, then contain the host",
        ],
    },
    "T1003.001": {
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "playbook": [
            "Assume every credential cached on the host is compromised; reset privileged and service accounts that logged on",
            "Hunt for lateral movement from this host using the dumped accounts",
            "Enable LSASS protection (RunAsPPL / Credential Guard) as a hardening action",
        ],
    },
    "T1574.002": {
        "name": "Hijack Execution Flow: DLL Side-Loading",
        "tactic": "Persistence / Defense Evasion",
        "playbook": [
            "Collect the DLL from the user-writable path and hash it",
            "Check what legitimate program loads it and how it got there",
        ],
    },
}


def technique(tid: str) -> dict:
    info = TECHNIQUES.get(tid, {"name": "Unknown", "tactic": "", "playbook": []})
    return {"id": tid, **info, "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}
