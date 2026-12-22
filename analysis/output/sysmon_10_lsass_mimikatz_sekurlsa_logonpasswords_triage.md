# EVTX triage report — sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx

- Total records parsed: **1** (unparsed: 0)
- Time range (UTC): 2019-03-17 19:37:11.661928+00:00 → 2019-03-17 19:37:11.661928+00:00
- Computers: {'PC04.example.corp': 1}
- Channels: {'Microsoft-Windows-Sysmon/Operational': 1}
- Event IDs: {'10': 1}

## Sysmon 10 — Process access

- 2019-03-17 19:37:11.661928+00:00 `C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe` → `C:\Windows\system32\lsass.exe` granted_access=0x00001010
  call_trace: `C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185|C:\Users\IEUser\Desktop\mimikatz_trunk\Win32... [395 chars total]`

