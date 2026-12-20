"""Benign HTTPS web service run at multiple IPs so hosts hit many destinations and C2 isn't isolated as a single new IP."""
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
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        log_level="warning",
        ssl_keyfile="/app/key.pem",
        ssl_certfile="/app/cert.pem",
    )
