from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from jinja2 import Environment, PackageLoader, select_autoescape

from sec_score.api.exceptions import register_exception_handlers
from sec_score.api.middleware import RequestContextMiddleware
from sec_score.api.routes import router
from sec_score.api.store import ReportStore
from sec_score.config import Settings, get_settings
from sec_score.logging_config import configure_logging, get_logger
from sec_score.rules.version import REPORT_TITLE

logger = get_logger("sec_score.api")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    configure_logging(settings)
    app.state.started_at = time.time()
    app.state.report_store = ReportStore(ttl_seconds=settings.report_ttl_seconds)
    logger.info(
        "service started",
        extra={
            "environment": settings.environment,
            "host": settings.api_host,
            "port": settings.api_port,
        },
    )
    yield
    logger.info("service stopped")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    app = FastAPI(
        title="Cloudera Security Check API",
        description=(
            "Run CDP security assessments against Cloudera Manager deployments. "
            "Returns JSON results plus HTML report preview and download."
        ),
        version=settings.version,
        lifespan=lifespan,
    )
    app.state.settings = settings

    register_exception_handlers(app)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(router, prefix="/api/v1")

    env = Environment(
        loader=PackageLoader("sec_score", "templates"),
        autoescape=select_autoescape(["html", "xml"]),
    )
    index_template = env.get_template("api_index.html")

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index_page() -> HTMLResponse:
        return HTMLResponse(index_template.render(title=REPORT_TITLE))

    @app.get("/docs-ui", response_class=HTMLResponse, include_in_schema=False)
    def docs_ui_redirect_note(request: Request) -> HTMLResponse:
        return HTMLResponse(
            f'<html><body><p>Open <a href="{request.base_url}docs">/docs</a> for the REST API.</p></body></html>'
        )

    return app


def main() -> None:
    import uvicorn

    settings = get_settings()
    configure_logging(settings)
    logger.info(
        "starting uvicorn",
        extra={"host": settings.api_host, "port": settings.api_port, "workers": settings.api_workers},
    )
    uvicorn.run(
        "sec_score.api.app:create_app",
        factory=True,
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.api_reload,
        workers=1 if settings.api_reload else settings.api_workers,
        log_level=settings.log_level.lower(),
    )


app = create_app()
