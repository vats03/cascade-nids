"""UNSW-NB15 attack_cat -> MITRE mapping: canonicalisation, conservative mappings,
unmapped 'Generic' excluded (not invented), and the new-vs-CIC technique set."""
from pipeline.unsw_taxonomy import classify, new_techniques, normalize_cat


def test_benign_and_empty_are_none():
    for raw in (None, "", "   ", "-", "Normal", "normal"):
        assert normalize_cat(raw) is None
        assert classify(raw) is None


def test_alias_canonicalisation():
    assert normalize_cat(" backdoor ") == "Backdoors"
    assert normalize_cat("Backdoors") == "Backdoors"
    assert normalize_cat(" Reconnaissance") == "Reconnaissance"


def test_mapped_categories():
    assert classify("DoS")["mitre"] == "T1499"
    assert classify("Exploits")["mitre"] == "T1190"
    b = classify(" backdoor ")
    assert b["mitre"] == "T1133" and b["new_vs_cic2017"] is True
    assert classify("Shellcode")["mitre"] == "T1203"
    assert classify("Worms")["mitre"] == "T1210"
    assert classify("Reconnaissance")["mitre"] == "T1595"


def test_generic_is_unmapped_not_invented():
    g = classify("Generic")
    assert g is not None and g["unmapped"] is True and g["mitre"] is None


def test_unknown_attack_cat_not_invented():
    u = classify("SomeFutureCategory")
    assert u["unmapped"] is True and u["mitre"] is None


def test_new_techniques_are_the_three_beyond_cic():
    assert new_techniques() == {"T1133", "T1203", "T1210"}
