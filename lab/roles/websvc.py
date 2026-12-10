"""Benign external web service (a legitimate third-party site/CDN). Several of these
run at distinct IPs so benign hosts talk to many destinations, which is what makes the
C2 just one more IP and removes the aggregate 'new destination' giveaway. HTTPS only."""
import os

import uvicorn
from fastapi import FastAPI

app = FastAPI()


@app.get("/")
def root():
    return {"ok": True}


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/assets/{n}")
def assets(n: int):
    return {"asset": n, "data": "x" * 200}


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "443"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning",
                ssl_keyfile="/app/key.pem", ssl_certfile="/app/cert.pem")
