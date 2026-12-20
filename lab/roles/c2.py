import base64

import uvicorn
from dnslib import QTYPE, RR, TXT
from dnslib.server import BaseResolver, DNSServer
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()
_TASKS = [b"recon", b"beacon", b"exfil"]
_state = {"n": 0}


@app.post("/telemetry")
async def telemetry(request: Request):
    await request.body()
    _state["n"] += 1
    if _state["n"] % 5 == 0:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return {"ack": True, "task": _TASKS[0].decode()}


@app.get("/health")
def health():
    return {"ok": True}


class TxtResolver(BaseResolver):
    def resolve(self, request, handler):
        reply = request.reply()
        cmd = base64.b64encode(b"continue").decode()
        reply.add_answer(RR(request.q.qname, QTYPE.TXT, rdata=TXT(cmd), ttl=5))
        return reply


if __name__ == "__main__":
    DNSServer(TxtResolver(), port=53, address="0.0.0.0").start_thread()
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8443,
        log_level="warning",
        ssl_keyfile="/app/key.pem",
        ssl_certfile="/app/cert.pem",
    )
