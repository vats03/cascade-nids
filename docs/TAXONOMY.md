# Security Taxonomy Mapping

Detection outputs are mapped to MITRE ATT&CK, OWASP, and CVE identifiers in `pipeline/taxonomy.py`.

MITRE ATT&CK is the primary classification target predicted by the model from flow metadata. OWASP and CVE fields are populated through deterministic lookup tables based on the predicted technique, dataset ground truth, or Tier-0 signature rather than model inference. When no applicable mapping exists, the field is left `null` (or an empty list for CVEs).

## MITRE ATT&CK

Primary classification target predicted across network and application-layer detections:

| Detection | Technique |
| --- | --- |
| HTTPS C2 beacon / botnet | `T1071.001` Application Layer Protocol: Web Protocols |
| DNS tunneling / fallback | `T1071.004` Application Layer Protocol: DNS |
| Staged exfiltration | `T1041` Exfiltration Over C2 Channel |
| Port scan / recon | `T1595` Active Scanning, `T1046` Network Service Discovery |
| Brute force (FTP/SSH/web) | `T1110` Brute Force |
| Volumetric DoS/DDoS | `T1498` Network Denial of Service |
| Slowloris / slow-HTTP | `T1499` Endpoint Denial of Service |
| Web exploit / SQLi / XSS | `T1190` Exploit Public-Facing Application |

## OWASP Top 10 (2021)

Populated only for web application attacks; returns `null` for network scans, C2, DNS tunneling, exfiltration, and DoS traffic.

| Detection | OWASP 2021 |
| --- | --- |
| SQL injection, XSS | `A03:2021` Injection |
| Brute force / credential attacks | `A07:2021` Identification and Authentication Failures |
| Heartbleed (outdated OpenSSL) | `A06:2021` Vulnerable and Outdated Components |

## CVE Attribution

CVE identifiers are attached only when explicitly defined by a Tier-0 Suricata signature or dataset ground truth (for example, Heartbleed maps to `CVE-2014-0160`). Encrypted flow detections without a specific vulnerability signature return an empty list.

## Detector Threat Model: OWASP Top 10 for LLM Applications (2025)

These controls apply to the Stage-2 LLM pipeline itself rather than detected network traffic:

* **LLM01:2025 Prompt Injection:** Attacker-controlled fields (SNI, DNS queries, URIs, User-Agents) are replaced with opaque tokens in `pipeline/sanitize.py` before prompt construction. Validated against Stage 6 Variation E injection tests.
* **LLM02:2025 Sensitive Information Disclosure:** Raw IP addresses and domain names remain isolated in the local forensics map and are never passed to the model.
* **LLM05:2025 Improper Output Handling:** All LLM responses are validated against a strict Pydantic schema before downstream persistence or display.
