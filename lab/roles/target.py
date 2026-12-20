"""Benign enterprise target: a small REST API plus a DNS resolver for lab names.
Both the workstation (benign) and the implant talk to it, so destinations are shared
across classes."""
import uvicorn
from dnslib import QTYPE, RR, A, DNSRecord
from dnslib.server import BaseResolver, DNSServer
from fastapi import FastAPI

app = FastAPI()


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/data")
def data():
    return {"rows": [{"id": i, "v": i * i} for i in range(50)]}


@app.get("/api/update")
def update():
    return {"version": "1.4.2", "changes": []}


class LabResolver(BaseResolver):
    def resolve(self, request, handler):
        reply = request.reply()
        reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("172.30.0.10"), ttl=60))
        return reply


if __name__ == "__main__":
    DNSServer(LabResolver(), port=53, address="0.0.0.0").start_thread()
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning",
                ssl_keyfile="/app/key.pem", ssl_certfile="/app/cert.pem")
