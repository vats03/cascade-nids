# Security Taxonomy Mapping

Detection outputs map to MITRE ATT&CK, OWASP, and CVE identifiers in `pipeline/taxonomy.py`.

MITRE ATT&CK is predicted by the model from flow metadata. OWASP and CVE fields are populated via deterministic lookup tables keyed by predicted technique, Tier-0 signature, or dataset ground truth (`null` or `[]` when unmapped).

## MITRE ATT&CK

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

Populated for web application attacks only; non-web detections return `null`.

| Detection | OWASP 2021 |
| --- | --- |
| SQL injection, XSS | `A03:2021` Injection |
| Brute force / credential attacks | `A07:2021` Identification and Authentication Failures |
| Heartbleed (outdated OpenSSL) | `A06:2021` Vulnerable and Outdated Components |

## CVE Attribution

CVEs are attached only when defined by a Tier-0 Suricata signature or labeled vulnerability (for example, Heartbleed maps to `CVE-2014-0160`). Detections without a specific vulnerability signature return `[]`.

## LLM Pipeline Controls (OWASP LLM Top 10, 2025)

Controls applied to the Tier-2 triage pipeline:

* **LLM01:2025 Prompt Injection:** Attacker-controlled fields (SNI, DNS queries, URIs, User-Agents) are replaced with opaque tokens in `pipeline/sanitize.py` before prompt construction.
* **LLM02:2025 Sensitive Information Disclosure:** Raw IP addresses and domain names remain in the local forensics map and are never sent to the model.
* **LLM05:2025 Improper Output Handling:** LLM responses are validated against a strict Pydantic schema before storage or display.
