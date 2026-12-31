# SOC135 – Multiple FTP Connection Attempt (EventID: 72)

## Alert Summary
- **Platform:** LetsDefend
- **Rule:** SOC135 - Multiple FTP Connection Attempt
- **Event ID:** 72
- **Alert Time:** `2021-03-07 17:09:50+03:00`
- **Severity / Type:** Medium / Proxy
- **Username / Hostname:** `www-data` / `Anonymous`
- **Source Address:** `42.192.84.19`
- **Destination:** `172.16.20.4` (`gitServer`), Port `21` (FTP)
- **Request URL:** `http://172.16.20.4/ftp/webUI.php`
- **Verdict:** True Positive (Blocked / Unsuccessful Attempt)

## Indicators of Compromise (IOCs)
| Type | Value | Context |
| :--- | :--- | :--- |
| IPv4 | `42.192.84.19` | External source IP (AS45090 / CN; no vendor malicious flags observed) |
| IPv4 | `172.16.20.4` | Internal target (`gitServer`, RFC1918 private IP) |
| URL | `http://172.16.20.4/ftp/webUI.php` | Referenced in alert request field |

## Investigation Steps
1. **Alert Triage:** Reviewed EventID 72 targeting `gitServer` (`172.16.20.4`) over FTP (port 21) with service/default indicators (`www-data`, `Anonymous`).
2. **Log Management Verification:** Queried `Source Address contains "42.192.84.19"` (`All Time`). Returned **4 Proxy events** between `15:09:15` and `15:09:38`, all targeting `172.16.20.4:21` from source port `42166` with `Status: Rejected`.
3. **Endpoint Security Context:** Checked host-side visibility for `gitServer` (`172.16.20.4`); no compromise or unauthorized session indicators were found (consistent with a perimeter/proxy-level rejection).
4. **Threat Intelligence:** Checked the external IP and internal URL on VirusTotal; no malicious vendor detections were reported on the external IP, and private IP context applies to the target.
5. **Telemetry Discrepancy Analysis:** The alert card listed `Device Action: Allowed`, whereas all 4 Proxy log entries showed `Status: Rejected`. No separate Firewall `Allowed` log was observed in the queried view, so this is documented as a field/telemetry discrepancy rather than confirmed compromise.

## Observed Proxy Log Timeline
| Timestamp | Type | Flow | Status |
| :--- | :--- | :--- | :--- |
| `2021-03-07 15:09:15` | Proxy | `42.192.84.19:42166 -> 172.16.20.4:21` | Rejected |
| `2021-03-07 15:09:15` | Proxy | `42.192.84.19:42166 -> 172.16.20.4:21` | Rejected |
| `2021-03-07 15:09:37` | Proxy | `42.192.84.19:42166 -> 172.16.20.4:21` | Rejected |
| `2021-03-07 15:09:38` | Proxy | `42.192.84.19:42166 -> 172.16.20.4:21` | Rejected |

## L1 Analyst Closing Note & Recommendations
- **Final Verdict:** True Positive (Blocked / Unsuccessful Attempt) — no immediate host isolation required.
- **Discrepancy Note:** Explicitly flag `Device Action: Allowed` vs. Proxy `Status: Rejected` during tier-2 handoff/closure so reporting remains accurate.
- **Follow-up:** Confirm FTP/port 21 exposure on `gitServer`, verify whether separate Firewall/IPS logs exist outside the Proxy view, and monitor for repeat scans from `42.192.84.19`.
