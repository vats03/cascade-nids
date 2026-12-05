"""Shared network clients. Benign and malicious roles BOTH import this, so their
TLS stack, header order and DNS behavior are byte-for-byte identical across classes.
Do not give the implant its own HTTP/DNS code: that would reintroduce a fingerprint."""
from __future__ import annotations

import os
import random
import time

import httpx
from dns import message, query, rdatatype

_CLIENT = httpx.Client(verify=False, timeout=10.0)  # self-signed lab certs


def http_get(url: str) -> httpx.Response:
    return _CLIENT.get(url)


def http_post(url: str, data: bytes) -> httpx.Response:
    return _CLIENT.post(url, content=data)


def dns_query(name: str, server: str, qtype: str = "A") -> list[str]:
    q = message.make_query(name, getattr(rdatatype, qtype))
    resp = query.udp(q, server, timeout=5.0)
    return [str(r) for rr in resp.answer for r in rr]


def jittered_sleep(base_s: float, jitter_frac: float) -> None:
    """Sleep base_s +/- jitter_frac. jitter_frac=0.3 -> +/-30%."""
    delta = base_s * jitter_frac
    time.sleep(max(0.0, random.uniform(base_s - delta, base_s + delta)))


def seed_from_env() -> random.Random:
    return random.Random(int(os.environ.get("SEED", "42")))
