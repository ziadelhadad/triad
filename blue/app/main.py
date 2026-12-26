"""blue service — placeholder so docker compose is complete from day one. Real code lands here."""
from fastapi import FastAPI

app = FastAPI(title="Cyber Pulse blue", version="0.0.1")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "blue"}
