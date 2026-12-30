# SOC139 - Meterpreter or Empire Activity (EventID: 78)

## Alert Summary
- **Severity:** High
- **Date:** 2021-03-15 14:15:01 (+03:00)
- **Host / Source IP:** `Alex - HP` (`172.16.17.55`)
- **Rule:** SOC139 - Meterpreter or Empire Activity
- **MITRE ATT&CK:** T1112 (Modify Registry)
- **Device Action:** Allowed
- **Verdict:** **True Positive**

## Investigation Findings

### 1. Malware & Hash Analysis
- **Alert File:** `cobaltstrike_shellcode.exe` (219.00 KB)
- **MD5:** `24d99ba5654cdf31141c66fd9417b7e0`
- **VirusTotal Result:** Related Cobalt Strike shellcode sample (`b9321c27be...`) flagged **62/68** as malicious (`trojan.cobaltstrike/cobalt`, `Backdoor:Win32/Beacon`).

### 2. Network & Log Correlation
- **Log Management (Firewall):** Outbound connections from `172.16.17.55:14411` to `120.79.181.138:443` (`2021-03-15 12:15:28` and `12:15:57`).
- **EDR Network Action:** Outbound connection to `120.79.181.138` at `15.03.2021 14:15`, aligning directly with the alert timestamp.
- **External IP Reputation (`120.79.181.138`):** VirusTotal **3/92** (`Malicious`/`Suspicious`), ASN `AS 37963 (Hangzhou Alibaba Advertising Co., Ltd.)`, Country: `CN`.

### 3. Endpoint Context (EDR - `Alex - HP`)
- **Processes:** `cobaltstrike_shellcode.exe` and suspiciously named `svchosts.exe` (typosquatting of `svchost.exe`).
- **Terminal History (`2020-12-21` — prior host context):**
  - Recon commands: `whoami`, `systeminfo`, `hostname`, `net users`, `echo %logonserver%`
  - PowerShell reverse shell attempt: `TCPClient(10.10.10.10,80)`
  - LOLBin downloads via `certutil.exe`: `https://221.181.185.200:8080/svchosts.exe` and `services.exe` saved to `C:\Users\Public\`
  - Account creation / persistence: `net user alexx H4rd2Cr4ck!. /add`
- **Separate Artifact Note:** `ccsvchst.exe` (MD5 `aba0a9709e6c11bc0b6ee21de36743e3`) does not match the alert hash and was flagged for separate verification.

## Containment & Remediation
1. Confirm whether an authorized red team/pentest window exists for `Alex`.
2. Isolate `Alex - HP` (`172.16.17.55`) from the network.
3. Investigate and disable the unauthorized account `alexx`.
4. Hunt across the environment for MD5 `24d99ba5654cdf31141c66fd9417b7e0`, `120.79.181.138`, and `221.181.185.200`.
5. Block confirmed IOCs on firewall/proxy/EDR and monitor for T1112 registry modifications.

## IOCs
- **MD5:** `24d99ba5654cdf31141c66fd9417b7e0`
- **External IP (C2):** `120.79.181.138`
- **External IP (Download Host):** `221.181.185.200`
- **Suspicious Account:** `alexx`
- **Suspicious Binaries:** `cobaltstrike_shellcode.exe`, `svchosts.exe`
