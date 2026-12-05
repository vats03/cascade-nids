"""FastAPI orchestrator: replays a PCAP through the cascade and writes alerts."""
from fastapi import FastAPI

app = FastAPI(title="two-stage-ids")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
