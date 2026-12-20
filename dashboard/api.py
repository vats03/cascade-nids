"""FastAPI health endpoint for the dashboard service."""
from fastapi import FastAPI

app = FastAPI(title="cascade-nids")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
