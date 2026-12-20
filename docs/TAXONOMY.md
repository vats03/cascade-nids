# Security Taxonomy Mapping

Detection labels map to MITRE ATT&CK, OWASP, and CVE identifiers in `pipeline/taxonomy.py` (lab runs and CIC-IDS2017) and `pipeline/unsw_taxonomy.py` (UNSW-NB15 `attack_cat`).

At inference time, Tier 2 predicts `mitre_technique` from serialized flow metadata and Tier 0 (`pipeline/suricata_runner.py`) extracts MITRE technique IDs from Suricata rule metadata. OWASP and CVE fields are populated during offline window construction (`pipeline/build_windows.py`) via deterministic lookup tables in `pipeline/taxonomy.py` (`null` or `[]` when unmapped) and passed through to dashboard events (`dashboard/build_events.py`).

## MITRE ATT&CK

| Detection | Technique | Source Module |
| --- | --- | --- |
| HTTPS C2 beacon / botnet | `T1071.001` Application Layer Protocol: Web Protocols | `taxonomy.py` |
| DNS tunneling / fallback | `T1071.004` Application Layer Protocol: DNS | `taxonomy.py` |
| Staged exfiltration | `T1041` Exfiltration Over C2 Channel | `taxonomy.py` |
| Port scan / recon / UNSW Analysis & Reconnaissance | `T1595` Active Scanning, `T1046` Network Service Discovery | `taxonomy.py`, `unsw_taxonomy.py` |
| Brute force (FTP/SSH/web) | `T1110` Brute Force | `taxonomy.py` |
| Volumetric DoS/DDoS | `T1498` Network Denial of Service | `taxonomy.py` |
| Slowloris / slow-HTTP / UNSW DoS & Fuzzers | `T1499` Endpoint Denial of Service | `taxonomy.py`, `unsw_taxonomy.py` |
| Web exploit / SQLi / XSS / UNSW Exploits | `T1190` Exploit Public-Facing Application | `taxonomy.py`, `unsw_taxonomy.py` |
| UNSW Backdoors | `T1133` External Remote Services | `unsw_taxonomy.py` |
| UNSW Shellcode | `T1203` Exploitation for Client Execution | `unsw_taxonomy.py` |
| UNSW Worms | `T1210` Exploitation of Remote Services | `unsw_taxonomy.py` |
| UNSW Generic | Unmapped (`null`) | `unsw_taxonomy.py` |

**Cross-dataset notes:**
* `pipeline/unsw_taxonomy.py` maps UNSW `DoS` and `Fuzzers` to `T1499`, whereas `pipeline/taxonomy.py` maps CIC-IDS2017 volumetric DoS/DDoS to `T1498` and slow-HTTP DoS to `T1499`.
* `T1133`, `T1203`, and `T1210` appear in fewer than 10 windows each in `UNSW-NB15_1` after 60 s windowing.

## OWASP Top 10 (2021)

Populated in `pipeline/taxonomy.py` for web application attacks only; non-web detections return `null`.

| Detection | OWASP 2021 |
| --- | --- |
| SQL injection, XSS | `A03:2021` Injection |
| Brute force / credential attacks | `A07:2021` Identification and Authentication Failures |
| Heartbleed (outdated OpenSSL) | `A06:2021` Vulnerable and Outdated Components |

## CVE Attribution

CVEs are attached only for explicitly labeled vulnerabilities in `pipeline/taxonomy.py` (for example, Heartbleed maps to `CVE-2014-0160`). All other detections return `[]`.

## LLM Pipeline Controls (OWASP LLM Top 10, 2025)

Controls applied to the Tier-2 triage pipeline:

* **LLM01:2025 Prompt Injection:** Attacker-controlled fields observed in Zeek `ssl.log` and `dns.log` (TLS SNI, DNS query names) are replaced in `pipeline/sanitize.py` with structural descriptors (`DOMAIN_k`, label count, length, first-label entropy, and allowlisted TLD or `other`) before prompt construction.
* **LLM02:2025 Sensitive Information Disclosure:** Raw IP addresses (`INTERNAL_HOST_k` / `EXTERNAL_IP_k`) and domain names are stripped before prompt serialization; `pipeline/build_windows.py` stores reverse mappings locally under `data/forensics/<window_id>.json`.
* **LLM05:2025 Improper Output Handling:** LLM responses are validated against the Pydantic `Verdict` schema (`model/stage2/schema.py`, `model/stage2/verifiers.py:parse`) before downstream use.
