import os
import json
import secrets
from pathlib import Path
from typing import Annotated
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import HTMLResponse
from pydantic import Field
from .security import Request, StrictModel, Policy
from .engine import Engine
from .store import Store
from .models import load_summarizer
from .benchmark import run_benchmark
from .learned_detector import load_model

def create_app(engine=None):
    engine = engine or Engine(Store(os.getenv("GATE_WARDEN_DB","gate_warden.db")), Policy(Path(os.environ["GATE_WARDEN_POLICY"]) if os.getenv("GATE_WARDEN_POLICY") else None),load_summarizer(),load_model(os.environ["GATE_WARDEN_DETECTOR_MODEL"]) if os.getenv("GATE_WARDEN_DETECTOR_MODEL") else None,os.getenv("GATE_WARDEN_DETECTOR_MODE","observe"))
    app = FastAPI(title="Gate Warden",version="0.2.0",description="Synthetic agent security lab. No real hiring or external actions.")
    api_key = os.getenv("GATE_WARDEN_API_KEY")
    reviewer_key = os.getenv("GATE_WARDEN_REVIEWER_KEY")
    def protect(x_api_key: Annotated[str|None,Header()]=None):
        if api_key and not secrets.compare_digest(x_api_key or "",api_key):
            raise HTTPException(401,"Invalid API key")
    class Review(StrictModel):
        token: str = Field(max_length=100)
        approve: bool

    @app.get("/",response_class=HTMLResponse)
    def home():
        return Path(__file__).with_name("index.html").read_text()
    @app.get("/health")
    def health():
        return {"status":"ok","mode":"offline" if engine.summarizer.__class__.__name__=="OfflineSummarizer" else "live","review":"separate-key" if reviewer_key else "simulated"}
    @app.post("/api/run",dependencies=[Depends(protect)])
    def run(request:Request):
        return engine.run(request)
    @app.post("/api/review/{approval_id}",dependencies=[Depends(protect)])
    def review(approval_id:str, review:Review, x_reviewer_key:Annotated[str|None,Header()]=None):
        if reviewer_key and not secrets.compare_digest(x_reviewer_key or "",reviewer_key):
            raise HTTPException(403,"Reviewer key required")
        result = engine.review(approval_id,review.token,review.approve)
        if result is None:
            raise HTTPException(409,"Expired, invalid or already used approval")
        return result
    @app.get("/api/holdout")
    def holdout():
        return json.loads(Path(__file__).with_name("public_holdout.json").read_text())
    @app.get("/api/benchmark",dependencies=[Depends(protect)])
    def benchmark():
        return run_benchmark()
    return app

app = create_app()
