# Home SOC Lab — Wazuh + Sysmon Detection & Investigation Project

A home SOC lab project built around a Wazuh SIEM and a Sysmon-instrumented
Windows endpoint, with its detection content and investigations developed
against **real recorded attack telemetry**: 56 events across four captures
from the public
[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
dataset, parsed and analysed with a Python triage tool written for this
project.

The emphasis is on the analyst workflow end-to-end: raw EVTX → structured
triage → timeline reconstruction → Sigma detections → written
investigations with ATT&CK mapping, alternative hypotheses, and response
actions.

**Author:** Yazan Daseh

---

## Status — what was actually done

This project distinguishes carefully between work that was **executed**
and material that is **documented for reproduction**:

**Executed for this portfolio (real, reproducible from this repo):**

- Downloaded four EVTX attack captures from EVTX-ATTACK-SAMPLES and
  parsed all **56 records** with `analysis/evtx_triage.py`
  (python-evtx). Every number in the investigations comes from the
  committed output in `analysis/output/`.
- Wrote and ran the triage tooling; its per-file reports and combined
  `summary.json` are committed alongside the samples.
- Authored six Sigma rules and validated them with the Sigma toolchain
  (`sigma check`, sigma-cli 4.2.0): **0 errors, 0 condition errors**
  (7 medium tag warnings against the validator's bundled ATT&CK
  dataset, documented in `detections/DETECTION_NOTES.md`). Each rule
  was additionally checked field-by-field against the sample it was
  written for.
- Wrote investigations INV-002 and INV-003 and a Kerberos triage
  summary from that analysis.

**Documented for reproduction (setup guides, not executed here):**

- The Wazuh single-node Docker deployment (`setup/docker-compose.yml`)
  and the Windows endpoint build (Wazuh agent + Sysmon +
  Atomic Red Team) in `setup/SETUP.md`. These files describe the lab
  the analysis workflow is designed to feed; they are not a claim
  that the stack was run for this portfolio.

## Architecture

```
+---------------------+   Wazuh agent    +---------------------------+
| Windows endpoint    |   1514/tcp       | Docker host               |
|                     | ---------------->|                           |
|  Sysmon (custom     |   Security +     |  wazuh.manager            |
|  config, setup/)    |   Sysmon         |  wazuh.indexer (9200)     |
|  Wazuh agent        |                  |  wazuh.dashboard (443)    |
|  Atomic Red Team    |                  |                           |
|  (test telemetry)   |                  |  Offline path used here:  |
+---------------------+                  |  EVTX -> evtx_triage.py   |
                                         +---------------------------+
```

- **SIEM:** Wazuh 4.9 single-node (manager / indexer / dashboard),
  official images, standard ports — `setup/docker-compose.yml`.
- **Endpoint telemetry:** Sysmon with a SwiftOnSecurity-style
  configuration (`setup/sysmonconfig.xml`) annotated with the ATT&CK
  techniques each rule group supports, plus the Windows Security
  channel.
- **Test telemetry (live lab):** Atomic Red Team tests mapped to the
  investigated techniques — see `setup/SETUP.md` step 4.
- **Offline analysis (executed):** public EVTX captures →
  `evtx_triage.py` → Sigma rules → investigations.

## Repository layout

| Path | Contents |
|---|---|
| `setup/` | `docker-compose.yml` (Wazuh single-node), `config/` (cert definitions), `sysmonconfig.xml`, `SETUP.md` (full reproduction guide) |
| `analysis/` | `evtx_triage.py`, `samples/` (4 EVTX captures), `output/` (4 triage reports, `summary.json`, Kerberos triage summary) |
| `detections/` | 6 Sigma rules + `DETECTION_NOTES.md` (evidence mapping and validation record) |
| `investigations/` | INV-002 (LSASS credential dumping), INV-003 (PsExec-style lateral movement) |

## Investigations

| ID | Title | Data | Headline finding |
|---|---|---|---|
| INV-002 | Credential Dumping: Mimikatz Reaching LSASS from PowerShell | 33 Sysmon events (IEWIN7) + 1 corroborating event (PC04.example.corp) | powershell.exe opened LSASS twice (GrantedAccess 0x1010) after loading the Mimikatz DLL set (samlib / vaultcli / cryptdll / WinSCard) |
| INV-003 | Lateral Movement: Service-Executed Meterpreter Stager (PsExec Pattern) | 10 Sysmon events (IEWIN7) | Service `hello` created with a PowerShell `ImagePath` unpacking a Base64+gzip Meterpreter stager; callback to port 4444; entire chain in 2.4 s |
| — | Kerberos Password Spraying (triage summary) | 12 Security events (domain controller) | 10 usernames from one source IP in 9 s, preceded by an audit-log clear (1102); see `analysis/output/kerberos_pwd_spray_4771_summary.md` |

INV-001 (phishing) lives in the companion project,
`../phishing-analyzer/`; numbering is continuous across the portfolio.

## ATT&CK coverage

| Technique | ID | Where evidenced |
|---|---|---|
| Brute Force: Password Spraying | T1110.003 | Kerberos sample; spray correlation rule |
| OS Credential Dumping: LSASS Memory | T1003.001 | INV-002; Sysmon 10 + Sysmon 7 rules |
| PowerShell | T1059.001 | INV-002, INV-003 |
| System Owner/User Discovery | T1033 | INV-002 (`whoami /user`) |
| SMB/Windows Admin Shares | T1021.002 | INV-003 |
| System Services: Service Execution | T1569.002 | INV-003; service-ImagePath rule |
| Obfuscated Files or Information | T1027 | INV-003 (Base64 + gzip stager) |
| Indicator Removal: Clear Windows Event Logs | T1070.002 | Kerberos sample (1102); log-cleared rule |
| Valid Accounts: Domain Accounts | T1078.002 | Kerberos sample (successful TGT — unresolved reading) |

## Detections index

| Rule | Signal | Sample it fires on |
|---|---|---|
| `win_security_kerberos_preauth_failure.yml` | 4771 / status 0x18 (base rule) | Kerberos spray (2 events) |
| `win_security_kerberos_password_spraying.yml` | ≥ 5 distinct accounts per source IP / 5 min (correlation) | Spray pattern — see notes for threshold discussion |
| `win_sysmon_lsass_access_by_non_system_process.yml` | Sysmon 10 → lsass.exe, read access mask | Mimikatz captures (3 events) |
| `win_sysmon_powershell_credential_dll_load.yml` | PowerShell loads samlib/vaultcli/cryptdll/WinSCard | Mimikatz capture (8 events) |
| `win_sysmon_service_install_encoded_powershell.yml` | Service ImagePath with encoded PowerShell | PsExec/Meterpreter capture |
| `win_security_audit_log_cleared.yml` | Security 1102 | Kerberos sample (1 event) |

Full evidence mapping: `detections/DETECTION_NOTES.md`.

## Reproduce the analysis

```bash
cd analysis
python3 -m venv .venv
.venv/bin/pip install python-evtx sigma-cli
.venv/bin/python evtx_triage.py samples/*.evtx --outdir output
.venv/bin/sigma check ../detections/
```

To stand up the full Wazuh + Sysmon lab instead, follow
`setup/SETUP.md`.

## Data and licensing

The EVTX samples are from
[sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
(GPL-licensed; see that repository for terms and per-sample credits).
They are included here at small size (68 KB each) so the analysis is
fully reproducible. All other content in this repository is my own
work for portfolio purposes.
