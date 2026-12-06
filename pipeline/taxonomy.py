"""Map dataset attack labels / MITRE techniques to security taxonomies.

Design: MITRE ATT&CK is the primary taxonomy for network malcode and is what the model
predicts. OWASP and CVE are DETERMINISTIC LOOKUPS from the technique/label, never model
guesses, because they cannot be inferred from encrypted flow metadata:

- OWASP Top 10 (2021) is a WEB-APPLICATION-vulnerability taxonomy. It applies only to the
  web-attack subset (SQL injection, XSS, web brute force). It is None for scans, botnet
  C2, DNS tunneling, exfiltration and DoS, which are not web-app vulnerabilities.
- OWASP LLM Top 10 (2025) describes risks to the DETECTOR (an LLM application), not the
  traffic. The only item relevant here is LLM01 Prompt Injection, defended by sanitizing
  attacker-controlled strings; see OWASP_LLM below. It is not a per-malcode label.
- CVE identifies a specific vulnerability and is attached only where a dataset or signature
  documents one (e.g. Heartbleed -> CVE-2014-0160). Never inferred, never invented.

Sources verified 2026-12-05:
  MITRE ATT&CK technique IDs: attack.mitre.org (T1071.001 Web Protocols, T1071.004 DNS,
    T1041 Exfiltration Over C2, T1046 Network Service Discovery, T1110 Brute Force,
    T1498 Network DoS, T1499 Endpoint DoS, T1190 Exploit Public-Facing Application,
    T1595 Active Scanning).
  OWASP Top 10 2021: owasp.org/Top10/2021.
  OWASP Top 10 for LLM Applications 2025: genai.owasp.org (LLM01 Prompt Injection ...).
"""
from __future__ import annotations

import re

MITRE_NAMES = {
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1041": "Exfiltration Over C2 Channel",
    "T1046": "Network Service Discovery",
    "T1110": "Brute Force",
    "T1498": "Network Denial of Service",
    "T1499": "Endpoint Denial of Service",
    "T1190": "Exploit Public-Facing Application",
    "T1595": "Active Scanning",
    "T1203": "Exploitation for Client Execution",
}

OWASP_WEB_2021 = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery (SSRF)",
}

# Detector-side only: risks to THIS LLM application, not labels on traffic.
OWASP_LLM_2025 = {
    "LLM01:2025": "Prompt Injection",            # defended by input sanitization (see sanitize.py)
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM05:2025": "Improper Output Handling",
}

# canonical_key -> {mitre: [...], owasp_web: id|None, cve: [...]}
_TAX = {
    # synthetic lab / C2
    "c2_web":        {"mitre": ["T1071.001"], "owasp_web": None, "cve": []},
    "c2_dns":        {"mitre": ["T1071.004"], "owasp_web": None, "cve": []},
    "exfiltration":  {"mitre": ["T1041"],     "owasp_web": None, "cve": []},
    "recon_scan":    {"mitre": ["T1595", "T1046"], "owasp_web": None, "cve": []},
    "botnet":        {"mitre": ["T1071.001"], "owasp_web": None, "cve": []},
    # brute force
    "brute_force":   {"mitre": ["T1110"], "owasp_web": "A07:2021", "cve": []},
    # DoS
    "dos_network":   {"mitre": ["T1498"], "owasp_web": None, "cve": []},
    "dos_endpoint":  {"mitre": ["T1499"], "owasp_web": None, "cve": []},
    # web attacks (OWASP applies here)
    "web_sqli":      {"mitre": ["T1190"], "owasp_web": "A03:2021", "cve": []},
    "web_xss":       {"mitre": ["T1190"], "owasp_web": "A03:2021", "cve": []},
    "web_bruteforce": {"mitre": ["T1110"], "owasp_web": "A07:2021", "cve": []},
    # exploits
    "heartbleed":    {"mitre": ["T1190"], "owasp_web": "A06:2021", "cve": ["CVE-2014-0160"]},
    "exploit":       {"mitre": ["T1190"], "owasp_web": None, "cve": []},
    "infiltration":  {"mitre": ["T1190"], "owasp_web": None, "cve": []},
    "benign":        {"mitre": [], "owasp_web": None, "cve": []},
}

# raw dataset label (lowercased) -> canonical key
_ALIASES = {
    "benign": "benign", "normal": "normal", "background": "benign",
    "ftp-patator": "brute_force", "ssh-patator": "brute_force",
    "ftp-bruteforce": "brute_force", "ssh-bruteforce": "brute_force",
    "dos hulk": "dos_network", "dos goldeneye": "dos_network",
    "dos slowloris": "dos_endpoint", "dos slowhttptest": "dos_endpoint",
    "ddos": "dos_network", "ddos attack-hoic": "dos_network",
    "ddos attacks-loic-http": "dos_network", "dos": "dos_network",
    "portscan": "recon_scan", "reconnaissance": "recon_scan", "analysis": "recon_scan",
    "bot": "botnet", "botnet": "botnet", "c&c": "c2_web",
    "heartbleed": "heartbleed", "exploits": "exploit", "backdoor": "exploit",
    "backdoors": "exploit", "shellcode": "exploit", "worms": "exploit",
    "generic": "exploit", "fuzzers": "recon_scan",
    "infiltration": "infiltration", "infilteration": "infiltration",
    "web attack – brute force": "web_bruteforce", "web attack - brute force": "web_bruteforce",
    "brute force -web": "web_bruteforce",
    "web attack – xss": "web_xss", "web attack - xss": "web_xss", "brute force -xss": "web_xss",
    "web attack – sql injection": "web_sqli", "web attack - sql injection": "web_sqli",
    "sql injection": "web_sqli",
}


def _norm(s: str) -> str:
    """Normalize a label so dash/encoding/spacing variants match (CIC web-attack labels
    use a Windows-1252 dash that arrives as a replacement char)."""
    return re.sub(r"[^a-z0-9]+", " ", str(s).lower()).strip()


# Aliases keyed by normalized label, so "Web Attack <dash> XSS" matches whatever the dash is.
_ALIASES_NORM = {_norm(k): v for k, v in _ALIASES.items()}


def classify(label: str | None) -> dict:
    """Return taxonomy for a dataset label or a MITRE id. OWASP/CVE are lookups, not guesses."""
    if not label:
        return {"label": "BENIGN", **_TAX["benign"], "mitre_names": []}
    s = str(label).strip()
    # Already a MITRE id -> find the canonical entry that owns it.
    if s.upper() in MITRE_NAMES:
        mid = s.upper()
        for key, tax in _TAX.items():
            if mid in tax["mitre"]:
                return {"label": key, **tax, "mitre_names": [MITRE_NAMES[m] for m in tax["mitre"]]}
        return {"label": mid, "mitre": [mid], "owasp_web": None, "cve": [],
                "mitre_names": [MITRE_NAMES[mid]]}
    key = _ALIASES_NORM.get(_norm(s))
    if key in (None, "normal"):
        tax = _TAX["benign"]
        return {"label": "BENIGN" if key == "normal" else s, **tax, "mitre_names": []}
    tax = _TAX[key]
    return {"label": key, **tax, "mitre_names": [MITRE_NAMES[m] for m in tax["mitre"]]}


def primary_mitre(label: str | None) -> str | None:
    """The single MITRE id used as the model's target for this label (or None if benign)."""
    m = classify(label)["mitre"]
    return m[0] if m else None
