"""UNSW-NB15 attack_cat -> MITRE ATT&CK mapping, for adding UNSW techniques to Stage-2
training (option 3: broaden MITRE coverage so attribution generalises beyond CIC-2017).

Each mapping is conservative and carries a confidence and a `new_vs_cic2017` flag (whether
it adds a technique id the CIC-2017 training days did not contain). Where a category has no
clean network-ATT&CK technique, it is left UNMAPPED and excluded from training rather than
given an invented id (zero-fabrication): UNSW "Generic" is a cryptographic attack against
block ciphers, which is not a network-observable ATT&CK technique.

Rationale per category (from the UNSW-NB15 paper's definitions):
  Fuzzers        feed malformed/random data to suspend a program/service  -> T1499 (medium; DoS-like)
  Analysis       port scans, spam, HTML-file penetration                  -> T1595 (medium; mixed probing)
  Backdoors      bypass authentication for remote access                  -> T1133 (medium) [NEW]
  DoS            denial of service                                        -> T1499 (high)
  Exploits       exploit a known vulnerability in an OS/app               -> T1190 (high)
  Reconnaissance information gathering / scanning                         -> T1595 (high)
  Shellcode      payload code to exploit a software vulnerability         -> T1203 (medium) [NEW]
  Worms          self-replicating spread via remote exploitation          -> T1210 (medium) [NEW]
  Generic        block-cipher cryptographic attack                        -> UNMAPPED (excluded)

CIC-2017 already covers T1071.001, T1110, T1190, T1498, T1499, T1595; UNSW genuinely adds
T1133, T1203, T1210 (the techniques to watch when measuring whether coverage closes the gap).
"""
from __future__ import annotations

# canonical attack_cat -> (technique, human_label, confidence, new_vs_cic2017)
UNSW_MITRE: dict[str, tuple[str, str, str, bool]] = {
    "Fuzzers":        ("T1499", "Endpoint Denial of Service",          "medium", False),
    "Analysis":       ("T1595", "Active Scanning",                     "medium", False),
    "Backdoors":      ("T1133", "External Remote Services",            "medium", True),
    "DoS":            ("T1499", "Endpoint Denial of Service",          "high",   False),
    "Exploits":       ("T1190", "Exploit Public-Facing Application",   "high",   False),
    "Reconnaissance": ("T1595", "Active Scanning",                     "high",   False),
    "Shellcode":      ("T1203", "Exploitation for Client Execution",   "medium", True),
    "Worms":          ("T1210", "Exploitation of Remote Services",     "medium", True),
}

# No clean network-ATT&CK technique: excluded from training rather than mislabelled.
UNMAPPED: set[str] = {"Generic"}

# raw spellings seen across the UNSW-NB15 CSV files -> canonical key
_ALIASES = {
    "backdoor": "Backdoors",
    "backdoors": "Backdoors",
    "reconnaissance": "Reconnaissance",
    "fuzzers": "Fuzzers",
    "analysis": "Analysis",
    "dos": "DoS",
    "exploits": "Exploits",
    "shellcode": "Shellcode",
    "worms": "Worms",
    "generic": "Generic",
}


def normalize_cat(raw: str | None) -> str | None:
    """Canonicalise a raw attack_cat cell. Returns None for benign/empty rows
    (UNSW uses '', '-', or 'Normal' for benign)."""
    if raw is None:
        return None
    s = str(raw).strip()
    if s == "" or s == "-" or s.lower() == "normal":
        return None
    return _ALIASES.get(s.lower(), s)


def classify(attack_cat: str | None) -> dict | None:
    """Map a raw attack_cat to a MITRE record, or None for benign.

    Returns None for benign/empty. For an attack category: a dict with `mitre`
    (the technique id, or None when the category is intentionally unmapped),
    `mitre_label`, `confidence`, `new_vs_cic2017`, and `attack_cat` (canonical).
    Callers exclude `mitre is None` rows from MITRE training (unmapped/unknown)."""
    cat = normalize_cat(attack_cat)
    if cat is None:
        return None
    if cat in UNMAPPED:
        return {"attack_cat": cat, "mitre": None, "mitre_label": cat,
                "confidence": "none", "new_vs_cic2017": False, "unmapped": True}
    hit = UNSW_MITRE.get(cat)
    if hit is None:
        # an attack row whose category we do not recognise: do not invent a label
        return {"attack_cat": cat, "mitre": None, "mitre_label": cat,
                "confidence": "none", "new_vs_cic2017": False, "unmapped": True}
    tech, label, conf, new = hit
    return {"attack_cat": cat, "mitre": tech, "mitre_label": label,
            "confidence": conf, "new_vs_cic2017": new, "unmapped": False}


def new_techniques() -> set[str]:
    """MITRE technique ids UNSW adds beyond CIC-2017 (the coverage-gain targets)."""
    return {t for (t, _l, _c, new) in UNSW_MITRE.values() if new}
