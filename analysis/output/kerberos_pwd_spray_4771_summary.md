# Triage Summary — Kerberos Password Spraying Sample

**Analyst:** Yazan Daseh · **Project:** Home SOC Lab · **Date:** 22 December 2026
**Artifact:** `analysis/samples/kerberos_pwd_spray_4771.evtx`
**Source:** Public sample dataset — EVTX-ATTACK-SAMPLES
(<https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES>). This is a
public sample used for a portfolio lab, not telemetry from a real
organisation. Full machine output:
`kerberos_pwd_spray_4771_triage.md` in this folder.

> This is a triage summary, not a full investigation. The two full
> investigations in this project are INV-002 (LSASS credential
> dumping) and INV-003 (PsExec-style lateral movement).

## What the excerpt contains

12 Security-log records from domain controller
`01566s-win16-ir.threebeesco.com`, spanning **9 seconds**
(2020-07-22 20:29:27–20:29:36 UTC):

| Event ID | Count | Detail |
|---|---|---|
| 1102 | 1 | Audit log cleared, 20:29:27 UTC — 9 s before the auth burst |
| 4768 | 9 | TGT requests: 7 failed (status 0x6), 2 succeeded (status 0x0) |
| 4771 | 2 | Pre-auth failures, status 0x18 (wrong password) |

## Findings

- **One source for everything.** All 11 Kerberos events came from
  172.16.66.1 (one event records the IPv6-mapped form
  `::ffff:172.16.66.1`), on near-consecutive source ports
  (55957–55969) — a single client process working through a list.
- **Ten distinct target usernames in nine seconds:** HD01, HD02,
  admin, admin02, svc-01, svc-02, bob (all 4768, status 0x6 —
  *principal unknown*, i.e. the accounts do not exist), Administrator
  and backdoor (4771, status 0x18 — accounts exist, password wrong),
  and normal (4768, status 0x0 — **success**, twice).
- **Pattern read:** the mix is a textbook password spray with a
  username-enumeration flavour — many accounts, one source, sub-second
  spacing, most guesses aimed at accounts that do not exist, wrong
  passwords against two that do, and one success. The successful
  logons for `normal` from the *same* source in the *same* second are
  the most important events in the excerpt: either the spray found a
  working password for that account, or `normal` is the operator's own
  account used from the same host. The excerpt alone cannot
  distinguish those two readings; in a real environment that question
  decides whether this is a contained exercise or an account
  compromise, and it is the first thing I would chase (logon sessions
  for `normal` after 20:29:36, and whether 172.16.66.1 is a known
  admin/test host).
- **The 1102 is ambiguous in the same way.** A Security log cleared
  nine seconds before a spray is either attack preparation
  (T1070.002) or the dataset author resetting the lab before recording
  the scenario. Both readings are left open here; the detection
  (`detections/win_security_audit_log_cleared.yml`) fires regardless,
  and off-host log forwarding is the control that makes the ambiguity
  moot.

## Detection linkage

- `detections/win_security_kerberos_preauth_failure.yml` — matches
  the two 4771/0x18 events.
- `detections/win_security_kerberos_password_spraying.yml` —
  correlation over distinct accounts per source; see
  `detections/DETECTION_NOTES.md` for why this excerpt alone sits
  below the 4771-only threshold and how a 4768 companion correlation
  closes the gap.
- `detections/win_security_audit_log_cleared.yml` — matches the 1102.

## ATT&CK

| Technique | ID | Evidence |
|---|---|---|
| Brute Force: Password Spraying | T1110.003 | 10 accounts, 1 source, 9 s |
| Valid Accounts: Domain Accounts | T1078.002 | Successful TGT for `normal` (unresolved reading) |
| Indicator Removal: Clear Windows Event Logs | T1070.002 | Event ID 1102 preceding the burst (unresolved reading) |
