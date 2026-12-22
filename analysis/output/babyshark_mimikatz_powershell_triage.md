# EVTX triage report — babyshark_mimikatz_powershell.evtx

- Total records parsed: **33** (unparsed: 0)
- Time range (UTC): 2019-04-18 16:55:37.014980+00:00 → 2019-04-18 17:03:03.441978+00:00
- Computers: {'IEWIN7': 33}
- Channels: {'Microsoft-Windows-Sysmon/Operational': 33}
- Event IDs: {'7': 11, '1': 7, '12': 4, '11': 3, '16': 2, '5': 2, '10': 2, '4': 1, '3': 1}

## Sysmon 1 — Process create

- 2019-04-18 16:55:37.125139+00:00 `C:\Windows\Sysmon.exe` parent=`C:\Windows\System32\services.exe`
  cmd: `C:\Windows\Sysmon.exe`
- 2019-04-18 16:55:37.125139+00:00 `C:\Windows\System32\wbem\unsecapp.exe` parent=`C:\Windows\System32\svchost.exe`
  cmd: `C:\Windows\system32\wbem\unsecapp.exe -Embedding`
- 2019-04-18 16:55:44.045090+00:00 `C:\Users\IEUser\Desktop\Sysmon.exe` parent=`C:\Windows\System32\cmd.exe`
  cmd: `sysmon -c sysmonconfig-18-apr-2019.xml`
- 2019-04-18 16:56:08.370066+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` parent=`C:\Windows\System32\cmd.exe`
  cmd: `Powershell`
- 2019-04-18 16:56:24.893827+00:00 `C:\Windows\System32\whoami.exe` parent=`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
  cmd: `"C:\Windows\system32\whoami.exe" /user`
- 2019-04-18 16:57:04.681038+00:00 `C:\Windows\System32\mmc.exe` parent=`C:\Windows\System32\eventvwr.exe`
  cmd: `"C:\Windows\system32\mmc.exe" "C:\Windows\system32\eventvwr.msc"`
- 2019-04-18 17:00:09.977482+00:00 `C:\Windows\System32\whoami.exe` parent=`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
  cmd: `"C:\Windows\system32\whoami.exe" /user`

## Sysmon 10 — Process access

- 2019-04-18 16:58:14.811880+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` → `C:\Windows\system32\lsass.exe` granted_access=0x00001010
  call_trace: `C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185`
- 2019-04-18 17:01:35.720774+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` → `C:\Windows\system32\lsass.exe` granted_access=0x00001010
  call_trace: `C:\Windows\SYSTEM32\ntdll.dll+4595c|C:\Windows\system32\KERNELBASE.dll+8185`

## Sysmon 7 — Image load

- 2019-04-18 16:58:12.979246+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\cryptdll.dll` (signed=true)
- 2019-04-18 16:58:13.389835+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\samlib.dll` (signed=true)
- 2019-04-18 16:58:13.650211+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\hid.dll` (signed=true)
- 2019-04-18 16:58:13.740339+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\WinSCard.dll` (signed=true)
- 2019-04-18 16:58:14.871967+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\vaultcli.dll` (signed=true)
- 2019-04-18 17:01:34.168541+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\cryptdll.dll` (signed=true)
- 2019-04-18 17:01:34.448944+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\samlib.dll` (signed=true)
- 2019-04-18 17:01:34.659248+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\hid.dll` (signed=true)
- 2019-04-18 17:01:34.689291+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\WinSCard.dll` (signed=true)
- 2019-04-18 17:01:35.680716+00:00 `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` loaded `C:\Windows\System32\vaultcli.dll` (signed=true)
- 2019-04-18 17:01:49.961250+00:00 `C:\Windows\System32\svchost.exe` loaded `C:\Windows\System32\wlanapi.dll` (signed=true)

## Sysmon 3 — Network connect

- 2019-04-18 16:57:52.910389+00:00 `C:\Windows\System32\mmc.exe` → fe80:0:0:0:80ac:4126:fa58:1b81 (IEWIN7) :135

## Sysmon 11 — File create

- 2019-04-18 16:57:06.954308+00:00 `C:\Windows\system32\svchost.exe` created `C:\Windows\System32\Tasks\Microsoft\Windows Defender\MP Scheduled Scan`
- 2019-04-18 17:03:03.321806+00:00 `C:\Windows\Explorer.EXE` created `C:\Users\IEUser\AppData\Roaming\Microsoft\Windows\Recent\sysmon.evtx.lnk`
- 2019-04-18 17:03:03.441978+00:00 `C:\Windows\Explorer.EXE` created `C:\Users\IEUser\AppData\Roaming\Microsoft\Windows\Recent\HTools (vboxsrv) (D).lnk`

