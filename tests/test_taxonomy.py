"""Taxonomy mapping: MITRE primary; OWASP only for web attacks; CVE only where documented."""
from pipeline.taxonomy import classify, primary_mitre


def test_network_malcode_has_mitre_no_owasp():
    # Scans, C2, DNS tunneling, exfil, DoS are not web-app vulns -> OWASP None.
    for label, mid in [("PortScan", "T1595"), ("Bot", "T1071.001"),
                       ("DoS Hulk", "T1498"), ("DDoS", "T1498")]:
        c = classify(label)
        assert mid in c["mitre"]
        assert c["owasp_web"] is None
        assert c["cve"] == []


def test_web_attacks_map_to_owasp():
    assert classify("Web Attack – Sql Injection")["owasp_web"] == "A03:2021"
    assert classify("Web Attack – XSS")["owasp_web"] == "A03:2021"
    assert classify("FTP-Patator")["owasp_web"] == "A07:2021"   # brute force -> auth failures


def test_cve_only_where_documented():
    assert classify("Heartbleed")["cve"] == ["CVE-2014-0160"]
    assert classify("DoS Hulk")["cve"] == []        # never invented


def test_mitre_id_passthrough_and_benign():
    assert primary_mitre("T1041") == "T1041"         # already an id
    assert classify("T1071.004")["mitre_names"] == ["Application Layer Protocol: DNS"]
    assert primary_mitre("BENIGN") is None
    assert classify(None)["label"] == "BENIGN"


def test_web_attack_dash_variants_normalize():
    # CIC labels use a non-UTF8 dash; all variants must map to the web-attack taxonomy.
    for lab in ["Web Attack � Brute Force", "Web Attack – Brute Force",
                "Web Attack - Brute Force"]:
        assert classify(lab)["owasp_web"] == "A07:2021"
    for lab in ["Web Attack � XSS", "Web Attack � Sql Injection"]:
        assert classify(lab)["owasp_web"] == "A03:2021"
