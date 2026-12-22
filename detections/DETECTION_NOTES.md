# Detection Notes — Home SOC Lab

Each Sigma rule in this folder was written against a specific public
EVTX sample in `../analysis/samples/` and checked field-by-field
against the real output of `../analysis/evtx_triage.py` (committed in
`../analysis/output/`). "Fires on" below means: the sample contains at
least one event whose fields satisfy the rule's selection, verified by
manual comparison with the triage output. The rules were **not**
executed in a live SIEM for this portfolio — the Wazuh stack in
`../setup/` is documented for reproduction — so this is
selection-level validation, not backend conversion testing.

All six rules were also validated with the Sigma toolchain:

```
$ sigma check detections/        # sigma-cli 4.2.0
Found 0 errors, 0 condition errors and 7 issues.
No rule errors found. No condition errors found.
```

The 7 remaining issues are all medium-severity `InvalidATTACKTagIssue`
warnings from the validator's bundled ATT&CK dataset, raised against
long-standing tags used across the SigmaHQ rule corpus
(`attack.credential_access`, `attack.lateral_movement`,
`attack.defense_evasion`, `attack.t1070.002`). The technique tags on
the other rules (e.g. `attack.t1003.001`, `attack.t1110.003`) pass.
The tags were kept as-is for consistency with the public Sigma corpus;
the warnings are recorded here rather than silently worked around.

---

## 1. `win_security_kerberos_preauth_failure.yml` (base rule)

- **Logic:** Security Event ID 4771 with Status `0x18`
  (pre-authentication failed / wrong password).
- **Sample evidence:** `kerberos_pwd_spray_4771.evtx` contains exactly
  2 matching events — 2020-07-22 20:29:36 UTC, target users
  `Administrator` and `backdoor`, both from source IP 172.16.66.1.
- **Note:** Deliberately low level on its own (a password typo creates
  the same event). It exists to feed rule 2.

## 2. `win_security_kerberos_password_spraying.yml` (correlation)

- **Logic:** `value_count` correlation over rule 1: ≥ 5 **distinct**
  TargetUserName values from one IpAddress within 5 minutes.
- **Sample evidence — stated honestly:** the sample excerpt alone
  would **not** trip this threshold on 4771 events alone (only 2
  distinct accounts). The spray in the sample is proven by the
  combined Kerberos picture the triage script extracts: 11 Kerberos
  events (9 × 4768 + 2 × 4771) covering **10 distinct usernames**
  (HD01, HD02, admin, admin02, svc-01, svc-02, bob, Administrator,
  backdoor, normal) from a single source IP inside **9 seconds**,
  including seven 4768 failures with status `0x6` (principal unknown —
  username enumeration) and two 4771 `0x18` failures against real
  accounts. In production I would pair this correlation with a
  companion 4768-failure correlation (status in {0x6, 0x18}, same
  grouping), because attackers who spray before accounts exist in the
  excerpt generate 4768 noise first. The threshold of 5 distinct
  accounts / 5 minutes is a starting point, not a tuned value.
- **ATT&CK:** T1110.003 (Password Spraying).

## 3. `win_sysmon_lsass_access_by_non_system_process.yml`

- **Logic:** Sysmon Event ID 10 (generic logsource
  `process_access`), TargetImage ends with `\lsass.exe`,
  GrantedAccess in a read-oriented mask list, source not a core
  Windows binary.
- **Sample evidence:** fires twice on
  `babyshark_mimikatz_powershell.evtx` — powershell.exe →
  lsass.exe, GrantedAccess `0x00001010`, at 16:58:14 and 17:01:35 UTC
  on IEWIN7 — and once on
  `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` —
  mimikatz.exe → lsass.exe, GrantedAccess `0x00001010`, call trace
  returning into mimikatz.exe. See INV-002.
- **ATT&CK:** T1003.001 (LSASS Memory).

## 4. `win_sysmon_powershell_credential_dll_load.yml`

- **Logic:** Sysmon Event ID 7 (generic logsource `image_load`),
  Image is powershell.exe, ImageLoaded is one of samlib.dll,
  vaultcli.dll, cryptdll.dll, WinSCard.dll.
- **Sample evidence:** `babyshark_mimikatz_powershell.evtx` contains
  11 ImageLoad events; 10 are powershell.exe loading five DLLs twice
  each (cryptdll, samlib, hid, WinSCard, vaultcli). The rule matches
  8 of those 10 loads (all except the two hid.dll loads, which are
  not in the rule's list). Each load set immediately precedes one of
  the LSASS accesses in rule 3 — the correlation of the two rules is
  the high-fidelity signal.
- **ATT&CK:** T1003.001, T1059.001.

## 5. `win_sysmon_service_install_encoded_powershell.yml`

- **Logic:** Sysmon Event ID 13 (generic logsource `registry_set`),
  TargetObject is a service `ImagePath`, Details contains a payload
  marker (`powershell`, `FromBase64String`, `-enc`, `IEX`), source is
  not msiexec.
- **Sample evidence:** fires on
  `LM_sysmon_psexec_smb_meterpreter.evtx` — at 20:26:51 UTC
  services.exe set
  `HKLM\System\CurrentControlSet\services\hello\ImagePath` to a
  2,422-character value containing both `powershell.exe -nop -w hidden
  -noni` and `[Convert]::FromBase64String(...)` wrapping a gzip
  Meterpreter stager. See INV-003.
- **ATT&CK:** T1569.002 (Service Execution), T1021.002 (SMB/Windows
  Admin Shares).

## 6. `win_security_audit_log_cleared.yml`

- **Logic:** Security Event ID 1102.
- **Sample evidence:** `kerberos_pwd_spray_4771.evtx` contains one
  1102 on the domain controller `01566s-win16-ir.threebeesco.com` at
  20:29:27 UTC — nine seconds **before** the first spraying event in
  the excerpt. Whether the clear was part of the exercise setup or
  the depicted attack cannot be determined from the excerpt alone
  (discussed in the Kerberos triage summary); the rule fires either
  way, which is the point — a cleared log on a DC is always worth a
  human look, and off-host log forwarding (the lab's Wazuh design)
  is what preserves the evidence.
- **ATT&CK:** T1070.002 (Clear Windows Event Logs).
