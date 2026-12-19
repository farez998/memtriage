# MemTriage

**Automated memory forensics triage for incident response, built on [Volatility 3](https://github.com/volatilityfoundation/volatility3).**

When a host is compromised, the memory image holds the evidence that never touches disk: injected code, decoded attacker commands, live C2 connections and hidden processes. Reviewing raw Volatility output by hand takes hours. MemTriage runs the key Volatility plugins, applies detection rules mapped to **MITRE ATT&CK**, and produces an analyst-ready report with a risk score, an annotated process tree, a timeline, extracted IOCs and **incident response playbook steps** for each technique found.

```
$ python -m memtriage analyze --input samples/case-phish-c2
Risk CRITICAL (score 295), 12 findings, 7 IOCs
  [CRITICAL] PID 4512   rundll32.exe     LSASS credential dumping command
  [CRITICAL] PID 4700   rundll32.exe     Injected executable memory
  [CRITICAL] PID 4800   update.exe       Process hidden from the active process list (possible DKOM rootkit)
  [HIGH    ] PID 4388   powershell.exe   winword.exe spawned powershell.exe
  [HIGH    ] PID 4388   powershell.exe   Suspicious PowerShell command line
  ...
```

See the full output in [`docs/sample-report/report.md`](docs/sample-report/report.md).

## What it detects

| Rule | What it looks for | ATT&CK |
|---|---|---|
| Hidden processes | In `psscan` (pool scanning) but missing from `pslist`, and not exited | T1014 |
| Phishing execution chain | Office apps or browsers spawning PowerShell, cmd, mshta, rundll32 and similar | T1204.002, T1059 |
| PowerShell abuse | Encoded commands (decoded automatically), hidden windows, download cradles, IEX | T1059.001, T1027, T1105 |
| LOLBin abuse | certutil, mshta, regsvr32, bitsadmin and rundll32 used to download or run remote code | T1218, T1105 |
| Credential dumping | comsvcs.dll MiniDump, procdump against LSASS, Mimikatz commands | T1003.001 |
| Masquerading | System names (svchost, lsass, services…) with the wrong parent, the wrong path or duplicate LSASS | T1036.005 |
| Code injection | `malfind` RWX private memory; MZ headers raised to critical; browser JIT regions lowered to low | T1055 |
| User-writable execution | EXEs and DLLs running from AppData, Temp, Public, ProgramData, Downloads | T1204.002, T1574.002 |
| Suspicious network | External connections from processes that should not use the network, or to common C2 ports | T1071 |

Each finding carries the evidence that triggered it, so the analyst can check the reasoning rather than trust a black box.

## Report output

Every run writes four files to the report folder:

- `report.md` and `report.html`: summary, findings with evidence, process tree, timeline, IOCs and the response playbook as a checklist
- `report.json`: the same data for SIEM or SOAR ingestion
- `iocs.csv`: IPs, URLs and file paths ready for blocking and fleet-wide hunting

Process tree from the sample case, with flagged processes marked:

```
explorer.exe (2140)
    chrome.exe (3020)  <-- LOW
    OUTLOOK.EXE (3300)
        WINWORD.EXE (4120)
            powershell.exe (4388)  <-- HIGH
                rundll32.exe (4512)  <-- CRITICAL
                certutil.exe (4560)  <-- HIGH
                svchost.exe (4620)  <-- HIGH
                rundll32.exe (4700)  <-- CRITICAL
```

## Usage

Requires Python 3.10+. MemTriage itself has no dependencies; Volatility 3 is only needed to process a raw memory image.

```bash
git clone https://github.com/farez998/memtriage && cd memtriage

# Triage a memory image (runs Volatility 3 for you)
pip install volatility3
python -m memtriage run --image host01.raw --out cases/host01

# Or triage Volatility JSON you already collected (vol -r json -f image windows.pslist > windows.pslist.json ...)
python -m memtriage analyze --input path/to/json/folder

# Automation: exit code 1 when risk reaches a level, for SOAR or CI pipelines
python -m memtriage analyze --input cases/host01/volatility --fail-on high
```

Plugins used: `windows.pslist`, `windows.psscan`, `windows.cmdline`, `windows.malfind`, `windows.netscan`, `windows.dlllist`. A plugin that fails is reported and skipped, so one bad plugin does not stop the triage.

## Sample case

`samples/case-phish-c2` is a **synthetic** case (fabricated data, RFC 5737 documentation IPs) built by `samples/make_sample.py`. It models a common intrusion: a user opens a macro-enabled Word attachment from Outlook, Word launches an encoded PowerShell download cradle, certutil pulls a DLL, the payload is injected into rundll32 and beacons to a C2 server on port 4444, LSASS is dumped with comsvcs.dll, a fake `svchost.exe` is dropped in AppData and a process is hidden from the active process list.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests cover every rule, including false-positive checks: exited processes are not reported as hidden, the real svchost is not flagged, browser JIT memory is lowered, and a clean process set produces no findings.

## Roadmap

- [ ] Test against public memory forensics challenge images and tune rules
- [ ] Linux memory support (`linux.pslist`, `linux.bash`, `linux.malfind`)
- [ ] YARA scanning of injected regions (`windows.vadyarascan`)
- [ ] Optional LLM-written executive summary of the findings
- [ ] Threat intel enrichment of extracted IOCs

## Disclaimer

MemTriage is a triage aid for authorized incident response and forensics work. Its heuristics point an analyst to what to review first; they do not replace analysis.

## License

MIT
