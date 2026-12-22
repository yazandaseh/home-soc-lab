# Home SOC Lab — Setup Guide

Step-by-step reproduction guide for the lab described in the project
[README](../README.md): a Wazuh single-node SIEM (Docker) receiving logs
from a Windows endpoint running Sysmon, with Atomic Red Team used to
generate test telemetry.

> **Honesty note:** This guide documents the deployment for
> reproduction. The analysis and investigations in this repository were
> executed against the public EVTX-ATTACK-SAMPLES dataset (see
> `../analysis/`); they do not depend on this stack having been run.
> See the README "Status" section for the exact split.

## Architecture

```
+-------------------+        Wazuh agent (1514/tcp)       +----------------------+
| Windows endpoint  | ----------------------------------> | Docker host          |
| - Wazuh agent     |        Windows Event Forwarding     | - wazuh.manager      |
| - Sysmon          |        (optional, see step 3)       | - wazuh.indexer      |
| - Atomic Red Team |                                     | - wazuh.dashboard    |
+-------------------+                                     +----------------------+
```

## Prerequisites

- Docker host (Linux VM or a Windows/Mac machine with Docker Desktop),
  ≥ 4 GB RAM free for the indexer, `docker compose` v2.
- Windows 10/11 endpoint (a VM is strongly recommended — the Atomic Red
  Team tests in step 4 execute real attack techniques).
- Network reachability from the endpoint to the Docker host on
  TCP 1514/1515.

## Step 1 — Generate certificates and start the Wazuh stack

The single-node deployment uses self-signed certificates between the
manager, indexer, and dashboard. From this `setup/` directory:

```bash
docker compose -f docker-compose.yml run --rm wazuh.certs-generator
docker compose -f docker-compose.yml up -d
```

Wait for the indexer to become healthy, then open the dashboard:

- URL: `https://<docker-host>/` (port 443)
- Default lab credentials: `admin` / `SecretPassword`

**Change every password in `docker-compose.yml` before using this
anywhere other than an isolated lab network.** The values in the file
are the well-known Wazuh demo defaults, kept so the stack starts
unmodified; they are not secrets.

## Step 2 — Install Sysmon on the Windows endpoint

1. Download Sysmon from Microsoft Sysinternals
   (<https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>)
   and unzip it.
2. Copy `sysmonconfig.xml` from this folder next to `Sysmon64.exe`.
3. From an elevated prompt:

```bat
Sysmon64.exe -accepteula -i sysmonconfig.xml
```

4. Confirm events are flowing:

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5
```

The configuration is structured after the SwiftOnSecurity
sysmon-config and is annotated with the ATT&CK techniques each rule
group supports. It deliberately captures, among other things:
ProcessAccess on `lsass.exe` (Event ID 10), ImageLoad of the
credential-access DLL set (Event ID 7), service registry writes
(Event ID 13), and the `\ntsvcs` / `\PSEXESVC` pipes (Event IDs 17/18).

## Step 3 — Enrol the Wazuh agent on the Windows endpoint

1. In the dashboard: **Agents → Deploy new agent → Windows**, and copy
   the generated install command (it embeds the manager address and a
   one-time enrolment key).
2. Run the command in an elevated PowerShell prompt on the endpoint,
   then:

```powershell
Start-Service WazuhSvc
```

3. Forward the Sysmon channel to the manager by adding this block to
   `C:\Program Files (x86)\ossec-agent\ossec.conf` inside
   `<ossec_config>`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>
```

4. Restart the agent (`Restart-Service WazuhSvc`) and confirm in the
   dashboard under **Agents** that the endpoint shows as *Active*, and
   under **Security events** that Sysmon events are arriving.

## Step 4 — Generate test telemetry with Atomic Red Team

Atomic Red Team (Red Canary) maps small, reversible attack tests to
MITRE ATT&CK. On the endpoint, in an elevated PowerShell session:

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1"
```

Run the tests that correspond to this project's investigations, one at
a time, and watch the alerts land in the dashboard:

| Atomic test | Technique | Project artefact |
|---|---|---|
| `Invoke-AtomicTest T1003.001 -TestNumbers 1` | OS Credential Dumping: LSASS Memory | INV-002 |
| `Invoke-AtomicTest T1569.002 -TestNumbers 1` | System Services: Service Execution (PsExec-style) | INV-003 |
| `Invoke-AtomicTest T1110.003` (guided, against a lab DC) | Brute Force: Password Spraying | `analysis/` Kerberos sample |

Clean up after each test with `-Cleanup`. Only ever run these tests on
machines you own, inside the isolated lab network.

## Step 5 — Hunt with the offline triage script (no stack required)

The analysis in this repository was produced offline from EVTX files
and can be reproduced without any of the above:

```bash
cd ../analysis
python3 -m venv .venv && .venv/bin/pip install python-evtx
.venv/bin/python evtx_triage.py samples/*.evtx --outdir output
```

Compare your output with the committed reports in `analysis/output/`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Dashboard shows no agents | Endpoint cannot reach manager on 1514/tcp, or enrolment key expired — redeploy from the dashboard |
| Sysmon events missing in Wazuh | The `<localfile>` blocks were not added, or the agent was not restarted after editing `ossec.conf` |
| Indexer container exits | Host `vm.max_map_count` too low — set `sysctl -w vm.max_map_count=262144` on Linux Docker hosts |
| No Event ID 10 LSASS events | Sysmon config not loaded — re-run `Sysmon64.exe -c sysmonconfig.xml` and confirm with `Sysmon64.exe -s` |
