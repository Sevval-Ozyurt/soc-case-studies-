# Incident Analysis Report: EDR Tampering Attempt via EDR-Freeze (SOC344)

## 1. Executive Summary
- Alert Name: SOC344 - EDR Tampering Attempt via EDR-Freeze (EventID: 322)
- Severity: High
- Target Host: WS-Prod-02 (172.16.20.69)
- Attacker Source IP: 212.8.243.56
- Compromised Account: EC2AMAZ-ILGVOIN\LetsDefend
- Attack Vector: RDP brute-force followed by successful remote logon (Logon Type 10), PowerShell activity, staging of `EDR-Freeze_1.0.zip` / `EDR-Freeze_1.0.exe` (SHA256: `970c7834e58b6ef22473875167a333dbb33bf7b667d1cb`), and EDR/process tampering behavior
- Final Verdict: True Positive (Malware / Defense Evasion - EDR Tampering)

## 2. Investigation Workflow & Step-by-Step Analysis

### A. Alert Triage & Threat Intelligence
- Alert Context: High-severity malware alert on `WS-Prod-02` (`172.16.20.69`) triggered at `2025-09-26 17:26:44+03:00` (`EventID: 322`), associated with MITRE ATT&CK techniques including `T1078`, `T1059.001`, `T1055`, `T1562`, `T1562.001`, and `T1489`.
- Hash & Threat Intelligence Check: SHA256 `970c7834e58b6ef22473875167a333dbb33bf7b667d1cb` (`EDR-Freeze_1.0.exe`) scored `52/70` malicious detections on VirusTotal as an offensive defense-evasion tool designed to suspend/blind security monitoring processes.

### B. Log Management & Authentication Analysis
- RDP Brute-Force & Successful Access: Network/OS logs targeting `172.16.20.69:3389` from source IP `212.8.243.56` showed failed authentication attempts (`EventID: 4625`) prior to a successful logon (`EventID: 4624`, `Logon Type: 10 - RemoteInteractive`).
- Staging & Execution Telemetry: Logs under `EC2AMAZ-ILGVOIN\LetsDefend` showed `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.zip` and `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe`, alongside `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` activity.
- Thread Creation / Injection Trace (`12:03:32` / UTC `13:03:32.063`): Observed a thread creation event (`NewThreadId: 6300`, `StartModule: C:\Windows\System32\KERNELBASE.dll`, `StartAddress: 0x00007FFA19464E60`, `StartFunction: CtrlRoutine`, `SourceProcessId: 876`) targeting `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe`.

### C. Endpoint Security Process Analysis
- PowerShell & EDR-Freeze Execution: Endpoint logs on `WS-Prod-02` confirmed `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe` (`Process User: EC2AMAZ-ILGVOIN\LetsDefend`) spawned from `C:\Windows\System32\WINDOWSPOWERSHELL\V1.0\powershell.exe` and invoking `C:\Windows\System32\WerFaultSecure.exe /h /pid 6080 /tid 6076 /encfile 236 /cancel 300 /type 268310`.

## 3. Key Artifacts & IoCs
- Attacker Source IP: 212.8.243.56
- Target Host & IP: WS-Prod-02 (172.16.20.69)
- Target Service / Port: RDP / TCP 3389
- Account: EC2AMAZ-ILGVOIN\LetsDefend
- Staged / Malicious Files:
  - `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.zip`
  - `C:\Users\LetsDefend\Downloads\EDR-Freeze_1.0.exe`
- SHA256 Hash: `970c7834e58b6ef22473875167a333dbb33bf7b667d1cb`
- Observed Binaries / Commands:
  - `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
  - `C:\Windows\System32\WerFaultSecure.exe /h /pid 6080 /tid 6076 /encfile 236 /cancel 300 /type 268310`

## 4. Investigation Timeline
1. 2025-09-26 11:59:43 - 12:00:02: Failed RDP logon attempts (`EventID: 4625`) from `212.8.243.56` to `172.16.20.69:3389`.
2. 2025-09-26 12:00:08: Successful remote interactive logon (`EventID: 4624`, `Logon Type: 10`) from `212.8.243.56` to `172.16.20.69:3389`.
3. 2025-09-26 12:01:30 - 12:02:34: Host activity under `EC2AMAZ-ILGVOIN\LetsDefend` involving `powershell.exe` and staged/downloaded `EDR-Freeze_1.0.zip` / `EDR-Freeze_1.0.exe` artifacts.
4. 2025-09-26 12:03:28 - 12:03:32: Remote thread / execution telemetry (`NewThreadId: 6300`, `CtrlRoutine` in `KERNELBASE.dll`) and `EDR-Freeze_1.0.exe` invoking `WerFaultSecure.exe`.

## 5. Containment & Remediation Actions
1. Host Isolation & Active Session Termination: Isolate `WS-Prod-02` from the network and terminate active RDP sessions / malicious processes (`EDR-Freeze_1.0.exe`, `powershell.exe`).
2. Perimeter & RDP Hardening: Block or restrict `212.8.243.56`, enforce MFA/network-level restrictions on RDP (`3389`), and audit failed/successful logon alerts.
3. Credential Reset & Artifact Removal: Reset credentials for `LetsDefend` and any potentially exposed accounts, and remove `EDR-Freeze_1.0.zip` and `EDR-Freeze_1.0.exe` after forensic preservation.
4. Endpoint & EDR Health Verification: Verify EDR/AV agent integrity and re-enable/confirm protection status across `WS-Prod-02`.

## 6. Key Takeaways for Analysts
- Correlate Access & Evasion Telemetry: Pairing RDP `4625` -> `4624` (`Logon Type 10`) logs with PowerShell and EDR tampering artifacts confirms active intrusion rather than an isolated false alarm.
- Watch for Legitimate-Looking Binaries in Evasion: Tools like `EDR-Freeze` abuse trusted system components/mechanisms to blind security controls; always check process lineage and thread/handle activity.
