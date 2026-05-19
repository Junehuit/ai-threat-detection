from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import get_settings
from app.database import SessionLocal, engine
from app.models.db import Base
from app.routers import alerts, events, rules
from app.seed import ensure_seed


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    data_dir = settings.project_root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "models").mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        ensure_seed(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AI Threat Detection Framework",
        description="Rule-based and isolation-forest anomaly detection over structured security events.",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(events.router, prefix=settings.api_prefix)
    app.include_router(rules.router, prefix=settings.api_prefix)
    app.include_router(alerts.router, prefix=settings.api_prefix)

    static_dir = settings.project_root / "static"
    if static_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=static_dir), name="assets")

    @app.get("/")
    def spa():
        index = static_dir / "index.html"
        if index.is_file():
            return FileResponse(index)
        return {"service": "ai-threat-detection", "docs": "/docs"}

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app


app = create_app()
