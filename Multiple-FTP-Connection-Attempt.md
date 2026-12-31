# Incident Analysis Report: Traffic to Blacklisted IP & PowerShell Execution (SOC112)

## 1. Executive Summary
- Alert Name: SOC112 - Traffic to Blacklisted IP (EventID: 43)
- Severity: Critical
- Source Host & IP: Jack (`172.16.17.21`)
- User Account: `jack2021`
- Destination IP & URL: `193.239.147.32` (Port `80`) / `http://193.239.147.32/OBBBOP.exe`
- User-Agent: `Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.15063; en-US) PowerShell/6.0.0`
- Proxy Action: Allowed
- Final Verdict: True Positive (Malware Delivery / Execution Activity)

## 2. Investigation Workflow & Step-by-Step Analysis

### A. Alert Triage & Threat Intelligence
- Reviewed the critical proxy alert (`SOC112`) involving `jack2021` on `Jack` (`172.16.17.21`) requesting `http://193.239.147.32/OBBBOP.exe` with a `PowerShell/6.0.0` user-agent and an `Allowed` action.
- Checked the target URL in VirusTotal, which returned a `14/92` malicious detection score across multiple security vendors.

### B. Log Management Analysis
- Queried `193.239.147.32` in Log Management and confirmed outbound HTTP traffic on port `80` from `172.16.17.21` (source port `23112`) with `Request Method: GET`, indicating an attempt to retrieve/download a remote resource.

### C. Endpoint Security Analysis (`Jack`)
- Inspected `Terminal History` (`31.01.2021 10:15 - 10:17`), identifying obfuscated `cmd` / `powershell` activity downloading `a.bat` from a shortened URL and subsequently executing the `.bat` script via `powershell.exe` and `cmd.exe`.
- Inspected `Network Action` (`31.01.2021 11:02`), confirming outbound connection activity toward `193.239.147.32`.

## 3. Key Indicators & Artifacts
- Source Host: `Jack` (`172.16.17.21`)
- Account: `jack2021`
- Malicious IP & Port: `193.239.147.32` / TCP `80`
- Request URL: `http://193.239.147.32/OBBBOP.exe`
- User-Agent: `PowerShell/6.0.0`
- Observed Script Artifact: `a.bat` (executed via `powershell.exe` and `cmd.exe`)

## 4. Investigation Timeline
1. `31.01.2021 10:15 - 10:17`: Obfuscated command execution downloading `a.bat` and running it via PowerShell and `cmd.exe` in `Terminal History`.
2. `31.01.2021 11:02`: Outbound network activity to `193.239.147.32` recorded in `Network Action`.
3. `2021-01-31 11:02:28+03:00`: `SOC112` alert triggered on `http://193.239.147.32/OBBBOP.exe` with `Allowed` proxy status.

## 5. Containment & Remediation Actions
- Isolate `Jack` (`172.16.17.21`) from the network and inspect active sessions and `jack2021` account activity.
- Block `193.239.147.32` and `http://193.239.147.32/OBBBOP.exe` at proxy/firewall controls and review why `Allowed` status occurred.
- Check the host for `a.bat`, `OBBBOP.exe`, or follow-on execution artifacts and run a full endpoint scan.

## 6. Key Takeaways for Analysts
- Allowed proxy status on a flagged IP/URL requires immediate endpoint correlation rather than assuming harmlessness.
- Combining HTTP `GET` logs, `Network Action`, and `Terminal History` helps separate simple misclicks from multi-step script download and execution chains.
