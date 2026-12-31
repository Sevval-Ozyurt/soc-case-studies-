# SOC134 - Suspicious WMI Activity (EventID: 71)

- **Host / IP:** Desktop-Anderson (`172.16.17.54`)
- **Alert Time:** 2021-03-07 16:50:43+03:00
- **Rule / MITRE:** SOC134 - Suspicious WMI Activity (`T1204`)
- **Artifact:** `exec.bat` (52.00 B) — Alert Hash: `50459310eded4c520ab5c9e3626a9300`
- **Device Action:** Allowed

## Plain-Language Summary
Think of WMI as Windows' built-in background helper. This alert flagged a tiny 52-byte `exec.bat` script tied to suspicious WMI activity that was not blocked (`Allowed`). However, the endpoint logs are from December 2020, there is no direct `exec.bat` hit in the captured EDR views, and the VirusTotal screenshot did not confirm an exact match with the alert's hash.

## Key Observations
- **Hash & Threat Intel Caveat:** The alert lists `50459310eded4c520ab5c9e3626a9300`, whereas the VirusTotal views displayed `be77e6113a985dc305be15ec419411bb840b69f8652d33fa919ae5c797b3ea85` (`1/61` detection, Kaspersky `UDS:Trojan.Script.Agent`; FileScan.IO `1/10` suspicious). I explicitly flagged this mismatch instead of treating it as verified proof.
- **Endpoint & Timeline Context:** Host last login and captured Terminal/Browser/Network history date to Dec 2020. `WmiPrvSE.exe` and reconnaissance commands (`whoami`, `tasklist`, `net user`, `ping 172.16.20.1`) were present, but no parent-child execution chain linking `WmiPrvSE.exe` to `exec.bat` at the alert timestamp was confirmed.

## Analyst Takeaway & Next Steps
- Do not assume "small file" or "low detection count" means safe, and do not force unrelated timestamps into a single attack narrative.
- Pivot to Log Management / Sysmon process-creation telemetry for `172.16.17.54` and re-verify the exact alert hash before taking containment action.
