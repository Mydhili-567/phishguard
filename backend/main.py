from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .scoring import analyze

app = FastAPI(title="PhishGuard", version="0.1.0")
FRONTEND = Path(__file__).resolve().parent.parent / "frontend"


class AnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)
    use_network: bool = True


@app.post("/analyze")
def analyze_endpoint(req: AnalyzeRequest):
    return analyze(req.text, req.use_network)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def index():
    return FileResponse(FRONTEND / "index.html")


app.mount("/static", StaticFiles(directory=FRONTEND), name="static")
