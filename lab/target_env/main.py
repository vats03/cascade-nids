"""Mock enterprise services plus a benign traffic generator.

TODO:
- REST API, DNS forwarder, SSH-like endpoint, DB port listener.
- Benign generator that ALSO produces periodic HTTPS/DNS (health checks,
  update polls, telemetry) so periodicity alone is not the label.
"""

if __name__ == "__main__":
    raise NotImplementedError("M1: implement target services and benign generator")
