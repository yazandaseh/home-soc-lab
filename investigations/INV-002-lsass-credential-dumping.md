# INV-002 — Credential Dumping: Mimikatz Reaching LSASS from PowerShell

| Field | Detail |
|---|---|
| Investigation ID | INV-002 |
| Analyst | Yazan Daseh |
| Date | 22 December 2026 |
| Classification | Credential access — LSASS memory (Mimikatz, in-memory and standalone) |
| Verdict | **Malicious (credential dumping)** |
| Confidence | High |
| Tooling | `analysis/evtx_triage.py` (this repository), manual event review |

> **Scope note:** The telemetry investigated here is a **public sample
> dataset** — two captures from the EVTX-ATTACK-SAMPLES repository
> (<https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES>) — analysed
> for this portfolio lab. The events are real recordings of real
> attack tooling running on the dataset authors' lab machines; they
> are not telemetry from any organisation I have worked for. The
> investigation is written and worked exactly as it would be for a
> production alert, so that the methodology, evidence handling, and
> reasoning are the substance of the exercise.

## 1. Executive summary

Sysmon telemetry from host IEWIN7 shows `powershell.exe` opening a
memory-read handle to `lsass.exe` **twice** in just over three minutes
(16:58:14 and 17:01:35 UTC, 18 April 2019), each time immediately
after loading the four-DLL combination that in-memory Mimikatz
(Invoke-Mimikatz) uses for `sekurlsa::logonpasswords` — `samlib.dll`,
`vaultcli.dll`, `cryptdll.dll`, and `WinSCard.dll`. The same
PowerShell session ran `whoami /user` twice, the standard
post-compromise identity check. A second, independent capture in the
same dataset shows the standalone variant of the same technique:
`mimikatz.exe` opening LSASS with the identical access mask, its call
trace returning into `mimikatz.exe` itself. Both captures are
credential dumping against LSASS (ATT&CK T1003.001). There is no
plausible benign explanation for the PowerShell behaviour, and the
verdict is malicious with high confidence. If these credentials were
harvested on a real network, every account logged on to IEWIN7 at the
time must be treated as compromised.

## 2. Scope and artifacts

- **Primary artifact:** `analysis/samples/babyshark_mimikatz_powershell.evtx`
  — 33 Sysmon events, host `IEWIN7`, 2019-04-18 16:55:37–17:03:03 UTC.
- **Corroborating artifact:**
  `analysis/samples/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx`
  — a single Sysmon Event ID 10, host `PC04.example.corp`,
  2019-03-17 19:37:11 UTC.
- **Analyser output:** `analysis/output/babyshark_mimikatz_powershell_triage.md`
  and `analysis/output/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords_triage.md`;
  combined statistics in `analysis/output/summary.json`.
- **Detections:** `detections/win_sysmon_lsass_access_by_non_system_process.yml`,
  `detections/win_sysmon_powershell_credential_dll_load.yml`.

Event-ID composition of the primary capture: 11 × EID 7 (ImageLoad),
7 × EID 1 (ProcessCreate), 4 × EID 12, 3 × EID 11 (FileCreate),
2 × EID 16, 2 × EID 5, **2 × EID 10 (ProcessAccess)**, 1 × EID 4,
1 × EID 3 (NetworkConnect).

Out of scope: the excerpts contain no authentication logs, so I cannot
say which credentials were in LSASS memory, whether the dumped
material was used afterwards, or how PowerShell was initially
launched by the operator. Those limits are reflected in the
confidence statement.

## 3. Methodology

I followed a standard credential-access triage flow: (1) parse both
EVTX captures with the project's triage script and extract per-event
fields rather than relying on the file names; (2) reconstruct a
timeline for the primary capture and separate environment-setup noise
from session activity; (3) examine the two ProcessAccess events in
detail — source, target, granted access mask, call trace; (4)
correlate the ImageLoad events against the known Mimikatz DLL set;
(5) test benign explanations against the evidence; (6) compare with
the corroborating standalone-Mimikatz capture; (7) map to ATT&CK and
record a verdict, indicators, and response actions.

## 4. Evidence and analysis

### 4.1 Timeline (primary capture, all times UTC, 2019-04-18)

| Time | Event | Significance |
|---|---|---|
| 16:55:37–16:55:44 | Sysmon service starts; operator runs `sysmon -c sysmonconfig-18-apr-2019.xml` from the Desktop | Lab setup — see §5 |
| 16:56:08 | `powershell.exe` created by `cmd.exe`, command line `Powershell` | Session of interest begins |
| 16:56:24 | PowerShell spawns `whoami.exe /user` | Discovery (T1033) |
| 16:57:04 | `mmc.exe` opens `eventvwr.msc` | Event Viewer opened — ambiguous, see §5 |
| 16:57:52 | `mmc.exe` network connection to a link-local address :135 | RPC from Event Viewer's remote-log plumbing; not C2-shaped |
| **16:58:14** | **PowerShell → LSASS, GrantedAccess 0x1010 (EID 10)** | **Credential dumping, instance 1** |
| 17:00:09 | PowerShell spawns `whoami.exe /user` again | Re-checking identity/context |
| **17:01:35** | **PowerShell → LSASS, GrantedAccess 0x1010 (EID 10)** | **Credential dumping, instance 2** |
| 17:03:03 | Explorer creates `.lnk` files for the exported `sysmon.evtx` | Dataset author collecting the log — after the fact |

### 4.2 The LSASS accesses

Both Event ID 10 records are identical in shape: source
`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, target
`C:\Windows\system32\lsass.exe`, **GrantedAccess 0x00001010** —
`PROCESS_VM_READ (0x0010)` combined with
`PROCESS_QUERY_LIMITED_INFORMATION (0x1000)`. That is a read-only
memory handle: exactly what a credential dumper needs and not what
process injection typically requests. The call trace in both events is
short — `ntdll.dll+4595c`, `KERNELBASE.dll+8185` — and, notably, does
**not** return into a `mimikatz.exe` image, because there is none:
this is Mimikatz loaded reflectively inside PowerShell
(Invoke-Mimikatz), which is why the ImageLoad evidence matters.

### 4.3 The DLL fingerprint

The capture holds 11 ImageLoad events. Ten are PowerShell loading five
DLLs, twice each: `cryptdll.dll`, `samlib.dll`, `hid.dll`,
`WinSCard.dll`, and `vaultcli.dll`. Read together, that set is the
working library set of `sekurlsa::logonpasswords`: `samlib` for SAM
interaction, `vaultcli` for Windows Vault credentials, `cryptdll` for
the DPAPI/crypto calls that decrypt credential material, and
`WinSCard` for smart-card logon data. The loads cluster immediately
before each LSASS access — load set, dump, load set, dump. Ordinary
PowerShell administration does not load this combination, in this
order, twice, bracketing two read handles to LSASS.

### 4.4 The corroborating capture

The second artifact removes any doubt about what this access pattern
means. On `PC04.example.corp` (2019-03-17 19:37:11 UTC), a single
Sysmon Event ID 10 records
`C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe` opening
`lsass.exe` with the **same GrantedAccess 0x1010**, and this time the
call trace returns repeatedly into `mimikatz.exe` itself. Same
target, same mask, named tool. The PowerShell capture is the
fileless form of the identical behaviour, which is precisely why the
detection in this project keys on target + access mask + source
reputation rather than on the string "mimikatz".

## 5. Alternative hypothesis considered and ruled out

**Hypothesis: this is the lab operator administering their own
machine.** Parts of the capture genuinely are the operator: the first
events are Sysmon being (re)configured (`sysmon -c
sysmonconfig-18-apr-2019.xml`), and the final events are the operator
exporting the log for publication. The Event Viewer session at
16:57:04 could, in isolation, be an admin inspecting logs.

The hypothesis fails on the specific events that matter. Reconfiguring
Sysmon explains EID 16 and the service start; it does not explain
PowerShell loading the Mimikatz credential DLL set — twice — and
taking a `PROCESS_VM_READ` handle to LSASS — twice — interleaved with
`whoami /user`. No administration task in the capture requires reading
LSASS memory, and the standalone-Mimikatz capture shows the same mask
produced by the named tool. The correct reading is a staged scenario:
an operator set up the sensor, then ran the attack tooling so the
telemetry would exist. That is a dataset-construction fact, not a
benign explanation of the behaviour itself — triaged as production
telemetry, this is credential dumping, full stop.

## 6. MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| OS Credential Dumping: LSASS Memory | T1003.001 | 2 × EID 10, PowerShell → LSASS, 0x1010; corroborated by mimikatz.exe capture |
| PowerShell | T1059.001 | Attack tooling hosted in `powershell.exe` |
| System Owner/User Discovery | T1033 | `whoami.exe /user` at 16:56:24 and 17:00:09 |
| Indicator Removal (possible) | T1070 | Event Viewer opened mid-session; no log-clear event present in the excerpt — recorded as possible, not established |

## 7. Verdict

**Malicious — LSASS credential dumping via in-memory Mimikatz in
PowerShell. Confidence: high.** The verdict rests on three
independent, mutually reinforcing observations (LSASS read access,
the Mimikatz DLL set, the discovery commands), plus an exact
behavioural match to a named-tool capture. Confidence is not
"certain" only because the excerpts cannot show what credential
material was actually extracted or used.

## 8. Recommended response actions (written for the real-world case)

1. Isolate IEWIN7 from the network; preserve memory and the Sysmon /
   Security logs before reboot (a reboot destroys the LSASS material
   but also the forensic state).
2. Treat every account with a logon session on the host as
   compromised: force password resets, revoke sessions/tokens, and
   prioritise any administrative or service accounts.
3. Hunt the estate for the same pattern using
   `detections/win_sysmon_lsass_access_by_non_system_process.yml` and
   the companion DLL-load rule; a single-host dump usually means the
   operator already had, or was seeking, a path onward.
4. Establish patient zero: how the PowerShell session was launched
   (the excerpt starts after `cmd.exe` spawned it) — pull the full
   Security log and any EDR process tree for the preceding hour.
5. Long-term: enable Credential Guard / LSA protection
   (`RunAsPPL`), restrict local admin, and alert on Sysmon EID 10 to
   LSASS as a high-severity detection — as configured in this lab's
   `setup/sysmonconfig.xml`.

## 9. Indicators of compromise

| Indicator | Type | Notes |
|---|---|---|
| `IEWIN7` | Host | Primary capture; treat all logon sessions as compromised |
| `PC04[.]example[.]corp` | Host | Corroborating capture (standalone mimikatz.exe) |
| `C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe` | File path | Source image in the corroborating EID 10 |
| `powershell.exe` → `lsass.exe`, GrantedAccess `0x1010` | Behaviour | The core detection pattern (INV-002) |
| DLL set `samlib.dll` + `vaultcli.dll` + `cryptdll.dll` + `WinSCard.dll` loaded by `powershell.exe` | Behaviour | Mimikatz-in-PowerShell fingerprint |
| `whoami.exe /user` spawned by `powershell.exe` | Behaviour | Discovery, 16:56:24 and 17:00:09 UTC |

No external network indicators exist in these excerpts; the single
network connection (Event Viewer RPC to a link-local address on
port 135) was assessed as benign plumbing and is deliberately not
listed as an IOC.
