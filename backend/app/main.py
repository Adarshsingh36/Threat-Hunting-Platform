
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from app.api.routes.intelligence import router as intelligence_router
from app.core.config import settings
from app.db.session import engine
from app.api.routes.events import router as events_router
from app.api.routes.alerts import router as alerts_router
from app.api.routes.hunting import router as hunting_router
from app.api.routes.iocs import router as ioc_router
from app.api.routes.wazuh import router as wazuh_router
from app.workers.wazuh_worker import wazuh_worker
from app.api.routes.reports import router as reports_router
app = FastAPI(
    title=settings.APP_NAME,
    description="Proactive Cyber Threat Hunting Platform",
    version=settings.APP_VERSION,
)

app.include_router(
    ioc_router,
    prefix=settings.API_V1_PREFIX,
)
@app.on_event("startup")
async def start_wazuh_worker():
    await wazuh_worker.start()


@app.on_event("shutdown")
async def stop_wazuh_worker():
    await wazuh_worker.stop()
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(
    wazuh_router,
    prefix=settings.API_V1_PREFIX,
)
app.include_router(
    reports_router,
    prefix=settings.API_V1_PREFIX,
)
# Register API routers
app.include_router(
    events_router,
    prefix=settings.API_V1_PREFIX,
)
app.include_router(
    alerts_router,
    prefix=settings.API_V1_PREFIX,
)
app.include_router(
    hunting_router,
    prefix=settings.API_V1_PREFIX,
)
app.include_router(
    intelligence_router,
    prefix=settings.API_V1_PREFIX,
)

@app.get("/", tags=["Root"])
async def root():
    return {
        "message": "Welcome to Threat Hunter",
        "status": "running",
    }


@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "application": settings.APP_NAME,
        "version": settings.APP_VERSION,
    }


@app.get("/health/database", tags=["Health"])
async def database_health():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

        return {
            "status": "connected",
            "database": "PostgreSQL",
        }

    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed",
        ) from exc
