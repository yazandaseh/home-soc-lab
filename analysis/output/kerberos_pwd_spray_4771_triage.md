# EVTX triage report — kerberos_pwd_spray_4771.evtx

- Total records parsed: **12** (unparsed: 0)
- Time range (UTC): 2020-07-22 20:29:27.321770+00:00 → 2020-07-22 20:29:36.437702+00:00
- Computers: {'01566s-win16-ir.threebeesco.com': 12}
- Channels: {'Security': 12}
- Event IDs: {'4768': 9, '4771': 2, '1102': 1}

## Kerberos authentication (4768 / 4771)

| Time (UTC) | EID | Target user | Status | Meaning | Source IP:Port |
|---|---|---|---|---|---|
| 2020-07-22 20:29:36.414827+00:00 | 4768 | HD01 | 0x00000006 | KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist) | 172.16.66.1:55961 |
| 2020-07-22 20:29:36.414856+00:00 | 4768 | admin | 0x00000006 | KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist) | 172.16.66.1:55958 |
| 2020-07-22 20:29:36.414928+00:00 | 4768 | svc-02 | 0x00000006 | KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist) | 172.16.66.1:55963 |
| 2020-07-22 20:29:36.414967+00:00 | 4768 | HD02 | 0x00000006 | KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist) | 172.16.66.1:55962 |
| 2020-07-22 20:29:36.414984+00:00 | 4768 | svc-01 | 0x00000006 | KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist) | 172.16.66.1:55960 |
| 2020-07-22 20:29:36.415049+00:00 | 4768 | bob | 0x00000006 | KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist) | 172.16.66.1:55957 |
| 2020-07-22 20:29:36.415371+00:00 | 4768 | admin02 | 0x00000006 | KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist) | 172.16.66.1:55966 |
| 2020-07-22 20:29:36.425364+00:00 | 4771 | Administrator | 0x00000018 | KDC_ERR_PREAUTH_FAILED (wrong password) | 172.16.66.1:55967 |
| 2020-07-22 20:29:36.425838+00:00 | 4771 | backdoor | 0x00000018 | KDC_ERR_PREAUTH_FAILED (wrong password) | 172.16.66.1:55968 |
| 2020-07-22 20:29:36.434698+00:00 | 4768 | normal | 0x00000000 | STATUS_SUCCESS | 172.16.66.1:55969 |
| 2020-07-22 20:29:36.437702+00:00 | 4768 | normal | 0x00000000 | STATUS_SUCCESS | ::ffff:172.16.66.1:52559 |

Distinct target users (10): Administrator, HD01, HD02, admin, admin02, backdoor, bob, normal, svc-01, svc-02
Distinct source IPs (2): 172.16.66.1, ::ffff:172.16.66.1

## Audit log cleared (1102)

- 2020-07-22 20:29:27.321770+00:00 on 01566s-win16-ir.threebeesco.com

