"""Map UNSW-NB15 attack_cat labels to MITRE ATT&CK technique IDs."""
from __future__ import annotations

# attack_cat -> (technique_id, label, confidence, new_vs_cic2017)
UNSW_MITRE: dict[str, tuple[str, str, str, bool]] = {
    "Fuzzers":        ("T1499", "Endpoint Denial of Service",        "medium", False),
    "Analysis":       ("T1595", "Active Scanning",                   "medium", False),
    "Backdoors":      ("T1133", "External Remote Services",          "medium", True),
    "DoS":            ("T1499", "Endpoint Denial of Service",        "high",   False),
    "Exploits":       ("T1190", "Exploit Public-Facing Application", "high",   False),
    "Reconnaissance": ("T1595", "Active Scanning",                   "high",   False),
    "Shellcode":      ("T1203", "Exploitation for Client Execution", "medium", True),
    "Worms":          ("T1210", "Exploitation of Remote Services",   "medium", True),
}

UNMAPPED: set[str] = {"Generic"}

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
    """Normalize a raw attack_cat value, returning None for empty or benign entries."""
    if raw is None:
        return None
    s = str(raw).strip()
    if s == "" or s == "-" or s.lower() == "normal":
        return None
    return _ALIASES.get(s.lower(), s)


def classify(attack_cat: str | None) -> dict | None:
    """Map a raw attack_cat to a MITRE metadata dict, or None if benign."""
    cat = normalize_cat(attack_cat)
    if cat is None:
        return None
    if cat in UNMAPPED:
        return {"attack_cat": cat, "mitre": None, "mitre_label": cat,
                "confidence": "none", "new_vs_cic2017": False, "unmapped": True}
    hit = UNSW_MITRE.get(cat)
    if hit is None:
        return {"attack_cat": cat, "mitre": None, "mitre_label": cat,
                "confidence": "none", "new_vs_cic2017": False, "unmapped": True}
    tech, label, conf, new = hit
    return {"attack_cat": cat, "mitre": tech, "mitre_label": label,
            "confidence": conf, "new_vs_cic2017": new, "unmapped": False}


def new_techniques() -> set[str]:
    """Return MITRE technique IDs present in UNSW-NB15 but not in CIC-2017."""
    return {t for (t, _l, _c, new) in UNSW_MITRE.values() if new}
