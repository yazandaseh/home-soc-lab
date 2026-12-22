# INV-003 — Lateral Movement: Service-Executed Meterpreter Stager (PsExec Pattern)

| Field | Detail |
|---|---|
| Investigation ID | INV-003 |
| Analyst | Yazan Daseh |
| Date | 22 December 2026 |
| Classification | Lateral movement / remote service execution — Meterpreter PowerShell stager |
| Verdict | **Malicious (remote service execution of a C2 stager)** |
| Confidence | High |
| Tooling | `analysis/evtx_triage.py` (this repository), manual event review |

> **Scope note:** The telemetry investigated here is a **public sample
> dataset** — a capture from the EVTX-ATTACK-SAMPLES repository
> (<https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES>) — analysed
> for this portfolio lab. The events are a real recording of a real
> exploitation framework executing on the dataset authors' lab
> machine; they are not telemetry from any organisation I have worked
> for. The investigation is written and worked exactly as it would be
> for a production alert, so that the methodology, evidence handling,
> and reasoning are the substance of the exercise.

## 1. Executive summary

Ten Sysmon events spanning **2.4 seconds** (2019-04-30 20:26:51.79 –
20:26:54.15 UTC) capture a complete remote-execution kill chain on
host IEWIN7. The Service Control Manager's RPC pipe (`\ntsvcs`)
connects; one second later `services.exe` registers a new service
named **`hello`** whose `ImagePath` is not a binary at all but a
command line: `cmd.exe` launching a hidden PowerShell that unpacks a
**gzip-compressed, Base64-encoded Meterpreter stager**. The service
spawns the payload chain (`services.exe` → `cmd.exe` →
`powershell.exe` → `powershell.exe`), the second PowerShell opens an
all-access handle to its sibling process — consistent with the
stager's reflective loading — the service is set to disabled, and
PowerShell connects out to **10.0.2.19 on port 4444**, the default
Metasploit handler port. This is the PsExec pattern (ATT&CK
T1021.002 + T1569.002) used to move laterally and execute a payload as
SYSTEM. No legitimate administration tool behaves this way, and the
verdict is malicious with high confidence.

## 2. Scope and artifacts

- **Artifact:** `analysis/samples/LM_sysmon_psexec_smb_meterpreter.evtx`
  — 10 Sysmon events, host `IEWIN7`, 2019-04-30 20:26:51–20:26:54 UTC.
- **Analyser output:** `analysis/output/LM_sysmon_psexec_smb_meterpreter_triage.md`;
  combined statistics in `analysis/output/summary.json`.
- **Detection:** `detections/win_sysmon_service_install_encoded_powershell.yml`.

Event-ID composition: 3 × EID 13 (RegistryEvent, service values),
3 × EID 1 (ProcessCreate), 2 × EID 3 (NetworkConnect), 1 × EID 18
(PipeConnected), 1 × EID 10 (ProcessAccess).

Out of scope: the excerpt is Sysmon-only. It does not include the
preceding SMB session (no 5145 share-access or 4624 Type-3 logon
events), so I cannot name the source host or the account used to
create the service from this artifact alone — in production those are
the first two pivots I would make (§8). The destination 10.0.2.19 is
in VirtualBox NAT address space, consistent with the dataset's lab
origin; it is treated as the C2 endpoint for this incident regardless.

## 3. Methodology

I followed a standard lateral-movement triage flow: (1) parse the
EVTX with the project's triage script and extract all fields,
including the full registry `Details` values; (2) order the ten
events into a timeline and identify the execution chain by parent
lineage; (3) decode the structure of the payload command line
(statically — flags, compression and encoding layers — without
executing anything); (4) test the legitimate-remote-administration
hypothesis against the specifics; (5) map to ATT&CK and record a
verdict, indicators, and response actions.

## 4. Evidence and analysis

### 4.1 Timeline (all times UTC, 2019-04-30)

| Time | Event | Significance |
|---|---|---|
| 20:26:51.79 | EID 18: pipe `\ntsvcs` connected, image `System` | SCM RPC pipe — a remote service-control operation is starting |
| 20:26:51.95 | EID 13: `services.exe` sets `services\hello\Start` = 3 | New service `hello`, demand-start |
| 20:26:51.98 | EID 13: `services.exe` sets `services\hello\ImagePath` (2,422 chars) | The payload — see §4.2 |
| 20:26:52.09 | EID 1: `cmd.exe`, parent `services.exe` | Service executes its ImagePath |
| 20:26:52.11 | EID 1: `powershell.exe`, parent `cmd.exe` | First-stage PowerShell |
| 20:26:52.36 | EID 1: `powershell.exe`, parent `powershell.exe` | Second stage runs the unpacked scriptblock |
| 20:26:52.37 | EID 10: PowerShell → PowerShell, GrantedAccess 0x1fffff | All-access handle between payload processes |
| 20:26:53.15 | EID 3: `System` → 10.0.2.19 :33801 | Outbound connection (kernel-attributed in Sysmon) |
| 20:26:53.20 | EID 13: `services.exe` sets `services\hello\Start` = 4 | Service disabled — the launcher has done its job |
| 20:26:54.15 | EID 3: `powershell.exe` → 10.0.2.19 :4444 | **Meterpreter handler port** |

The whole sequence — connect, register, execute, phone home,
self-disable — completes in under two and a half seconds. That tempo
is itself evidence: it is a framework's automated module run, not a
human administering a machine.

### 4.2 The payload

The `ImagePath` value is the centre of the case:

```
%COMSPEC% /b /c start /b /min powershell.exe -nop -w hidden -noni -c
"if([IntPtr]::Size -eq 4){$b='powershell.exe'}else{...syswow64...};
$s=New-Object System.Diagnostics.ProcessStartInfo; ...
&([scriptblock]::Create((New-Object IO.StreamReader(
  New-Object IO.Compression.GzipStream(
    New-Object IO.MemoryStream(
      ,[Convert]::FromBase64String('H4sIAIuvyFwCA7VW+2/...'))),
    [IO.Compression.CompressionMode]::Decompress))).ReadToEnd()))"
```

Four properties matter. **(1) Evasion flags:** `-nop` (no profile),
`-w hidden` (hidden window), `-noni` (non-interactive) — the payload
is built to be invisible to the logged-on user. **(2) Layered
encoding:** the inner payload is Base64 (`H4sIA…` is the Base64
signature of a gzip header) wrapping a GzipStream — the standard
Metasploit PowerShell stager construction, designed so the actual
shellcode never appears as readable text in the registry or on disk.
**(3) Architecture shim:** the script first re-launches the correct
32/64-bit PowerShell, a boilerplate block from the same framework
template. **(4) The destination:** the unpacked stage connects to
port **4444**, Metasploit's default handler port, at 10.0.2.19. I
identified the payload family from these structural properties; I did
not execute or fully decode it, and nothing in this verdict depends
on the decoded bytes.

### 4.3 The ProcessAccess event

At 20:26:52.37 the first-stage PowerShell opens the second-stage
PowerShell with **GrantedAccess 0x001fffff (PROCESS_ALL_ACCESS)**.
The Meterpreter PowerShell stager loads its next stage reflectively
into a PowerShell process, and an all-access handle between the two
payload processes is consistent with that hand-off. One data-quality
note: the event's `SourceImage` field is partially truncated in the
source sample (`50\Windows\System32\...powershell.exe`). I report it
as recorded rather than silently repairing it; the target, mask, and
timestamp are intact and the parent lineage from the EID 1 events
independently establishes which processes these were.

## 5. Alternative hypothesis considered and ruled out

**Hypothesis: this is a systems administrator using PsExec (or a
similar tool) for legitimate remote management.** PsExec is dual-use,
so this deserves a direct test. It fails on four specifics:

1. **The service is wrong.** Genuine PsExec creates a service named
   `PSEXESVC` whose ImagePath points at the `psexecsvc.exe` binary.
   This service is named `hello` and its ImagePath is an interpreted
   command line — a hallmark of Metasploit's `exploit/windows/smb/
   psexec` and `psexec_psh` modules, not of the Sysinternals tool.
2. **The payload is wrong.** No administration workflow ships a
   hidden-window, profile-less PowerShell whose only job is to
   decompress and execute an opaque blob.
3. **The network behaviour is wrong.** The process calls back to a
   single host on the Metasploit default port 4444 within a second
   of execution; management tools connect to their console, on their
   own ports, with identifiable binaries.
4. **The lifecycle is wrong.** The service is set to disabled
   (`Start` = 4) about a second after it runs — a launcher disposing
   of itself, not a managed service being installed.

Each property is individually damning; together they exclude the
benign reading. What remains genuinely open is *who* operated the
framework and from which host — the excerpt cannot answer that, and
§8 treats it as the priority collection gap.

## 6. MITRE ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| SMB/Windows Admin Shares | T1021.002 | Remote service creation over the SCM pipe — the PsExec access pattern |
| System Services: Service Execution | T1569.002 | Service `hello` created and started by `services.exe` |
| PowerShell | T1059.001 | Both payload stages run in `powershell.exe` |
| Obfuscated Files or Information | T1027 | Base64 + gzip layered encoding of the stager |
| Process Injection (possible) | T1055 | PowerShell → PowerShell handle with PROCESS_ALL_ACCESS during stage hand-off |
| Application Layer Protocol (C2) | T1071 | Outbound session to 10.0.2.19:4444 (and :33801) |

## 7. Verdict

**Malicious — remote service execution of a Meterpreter stager,
consistent with PsExec-style lateral movement. Confidence: high.**
The service registration, payload structure, execution lineage, and
callback port corroborate one another inside a 2.4-second window.
Confidence stops short of absolute only on attribution: the excerpt
identifies the mechanism conclusively but not the operator or the
source host.

## 8. Recommended response actions (written for the real-world case)

1. Isolate IEWIN7 immediately; a live Meterpreter session means an
   operator may be interactive. Preserve memory before any reboot.
2. Identify the source: pull Security 4624 (Type 3) and 5145 events
   and SMB session setup for the minutes before 20:26:51 to find the
   originating host and the account that created the service — that
   account's credentials are compromised by definition.
3. Sweep the estate for the pattern: any service whose `ImagePath`
   contains `powershell` plus `FromBase64String` (detection:
   `detections/win_sysmon_service_install_encoded_powershell.yml`),
   and any host that created a service in the same window.
4. Block and hunt on the C2 indicators (10.0.2.19 :4444 / :33801 in
   this lab capture; in production, the equivalent external address)
   and review proxy/firewall logs for other internal hosts calling
   the same destination.
5. Reset the credentials used for the lateral movement and audit
   where else they were used; then reduce standing admin rights —
   PsExec-pattern movement only works with credentials that are
   already administrative on the target.
6. Long-term: restrict workstation-to-workstation SMB, require SMB
   signing, and alert on service creation (Security 4697 / Sysmon
   13) with non-binary ImagePath values, as configured in this lab's
   `setup/sysmonconfig.xml`.

## 9. Indicators of compromise

| Indicator | Type | Notes |
|---|---|---|
| `IEWIN7` | Host | Compromised endpoint in this capture |
| `hello` | Service name | Malicious service; key `HKLM\System\CurrentControlSet\services\hello` |
| `10.0.2[.]19` :4444, :33801 | Network | Stager callback; 4444 is the Metasploit default (lab NAT address in this dataset) |
| `\ntsvcs` pipe connection immediately preceding service creation | Behaviour | SCM-over-RPC precursor (EID 18) |
| Service `ImagePath` containing `powershell.exe -nop -w hidden -noni` and `FromBase64String` | Behaviour / registry | Core detection pattern (INV-003) |
| Base64 string beginning `H4sIA` in a service `ImagePath` | Artefact | Base64 signature of a gzip stream — the compressed stager |
