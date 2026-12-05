# Security taxonomy mapping

How detections map to MITRE ATT&CK, OWASP, and CVE, and the honest boundaries. Code:
`pipeline/taxonomy.py`. IDs verified against official sources on 2026-12-05.

## Principle

MITRE ATT&CK is the primary taxonomy and the only one the model predicts, because it is
what flow metadata can support. OWASP and CVE are **deterministic lookups** from the
predicted technique / dataset label, never model guesses, because they cannot be inferred
from encrypted flow metadata. Where a mapping does not apply, the field is null; we do not
fabricate one.

## MITRE ATT&CK (primary, model target)

| Detection | Technique |
|---|---|
| HTTPS C2 beacon / botnet | T1071.001 Application Layer Protocol: Web Protocols |
| DNS tunneling / fallback | T1071.004 Application Layer Protocol: DNS |
| Staged exfiltration | T1041 Exfiltration Over C2 Channel |
| Port scan / recon | T1595 Active Scanning, T1046 Network Service Discovery |
| Brute force (FTP/SSH/web) | T1110 Brute Force |
| Volumetric DoS/DDoS | T1498 Network Denial of Service |
| Slowloris / slow-HTTP | T1499 Endpoint Denial of Service |
| Web exploit / SQLi / XSS | T1190 Exploit Public-Facing Application |

## OWASP Top 10 (2021) — web-attack subset only

OWASP Top 10 is a web-application-vulnerability taxonomy. It is populated **only** for web
attacks and is null for scans, C2, DNS tunneling, exfiltration and DoS (those are not
web-app vulnerabilities).

| Detection | OWASP 2021 |
|---|---|
| SQL injection, XSS | A03:2021 Injection |
| Brute force / credential attacks | A07:2021 Identification and Authentication Failures |
| Heartbleed (outdated OpenSSL) | A06:2021 Vulnerable and Outdated Components |

## OWASP Top 10 for LLM Applications (2025) — the detector's own security

This describes risks to our LLM detector, not the traffic. It is not a per-malcode label.

- **LLM01:2025 Prompt Injection** is the real one here: attacker-controlled strings (SNI,
  DNS queries, URIs, User-Agents) could carry instructions into the Stage-2 prompt. We
  defend by replacing them with opaque tokens before the prompt (`pipeline/sanitize.py`),
  and Stage 6 Variation E tests it. Also relevant: LLM02 Sensitive Information Disclosure
  (raw IPs/domains kept only in the local forensics map) and LLM05 Improper Output
  Handling (every LLM output is validated against the Pydantic schema before use).

## CVE — only where documented

A CVE is attached only when a dataset or a Tier-0 signature documents a specific
vulnerability (e.g. Heartbleed -> CVE-2014-0160). CVEs are never inferred from flow
metadata and never invented. Most detections carry an empty CVE list.
