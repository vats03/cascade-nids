"""Replace identifying and attacker-controlled strings before modelling.

Raw domains/SNI/User-Agents never reach either model: they become structural
descriptors plus a per-window token. This also blocks prompt injection into
the Stage-2 LLM.
"""
import ipaddress
import math
from collections import Counter

# The descriptor echoes the TLD (last label) as a feature. An attacker controls the whole
# SNI/DNS name, so the last label is an injection channel. We echo it only when it is a TLD
# actually observed in the CIC-2017 / UNSW-NB15 / lab data (below); any other value becomes
# "other". This is zero distribution shift for real traffic (every observed TLD is kept) and
# closes the channel (attacker text -> "other"). Extend the set if new benign TLDs appear.
_KNOWN_TLDS = frozenset(
    "com net none ca arpa org local io jp tv ru uk de pl br cn in it fr ir ws mobi kr tw co "
    "me nl to pe id no mx by vn cc tr us se gov fi la ms edu ar biz at pt es gr ua au info im "
    "porn vc ro club bid st ma si fm hu iq cm gt th gg so bo il cz online pk link pr press za "
    "vg tn ba eu lv kz li ad mg click tech eg gl asia am my ch ke sa ag ly bz media do is xyz "
    "aero md tc jo ph be dk solutions cx int gh sh nz sg comhttps".split())


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class WindowTokenizer:
    """Per-window mapping of IPs and domains to stable tokens."""

    def __init__(self, internal_nets: list[str]):
        self.internal = [ipaddress.ip_network(n) for n in internal_nets]
        self.ip_map: dict[str, str] = {}
        self.domain_map: dict[str, str] = {}

    def ip(self, addr: str) -> str:
        if addr not in self.ip_map:
            is_int = any(ipaddress.ip_address(addr) in n for n in self.internal)
            kind = "INTERNAL_HOST" if is_int else "EXTERNAL_IP"
            count = sum(v.startswith(kind) for v in self.ip_map.values()) + 1
            self.ip_map[addr] = f"{kind}_{count}"
        return self.ip_map[addr]

    def domain(self, name: str) -> str:
        """Return a descriptor like 'DOMAIN_2(labels=3,len=27,ent=3.41,tld=org)'."""
        name = name.rstrip(".").lower()
        if name not in self.domain_map:
            self.domain_map[name] = f"DOMAIN_{len(self.domain_map) + 1}"
        labels = name.split(".")
        first = labels[0] if labels else ""
        tld = labels[-1] if len(labels) > 1 else "none"
        if tld not in _KNOWN_TLDS:          # attacker-controlled last label -> no raw echo
            tld = "other"
        return (
            f"{self.domain_map[name]}(labels={len(labels)},len={len(name)},"
            f"ent={shannon_entropy(first):.2f},tld={tld})"
        )

    def forensics_map(self) -> dict:
        return {"ip_token_map": {v: k for k, v in self.ip_map.items()},
                "domain_token_map": {v: k for k, v in self.domain_map.items()}}
