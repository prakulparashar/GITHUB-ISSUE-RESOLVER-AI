"""FastAPI OAuth callback and workflow control endpoints."""

import logging
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from urllib.parse import urlparse

from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, HttpUrl, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from langgraph.types import Command

from .auth import GitHubAuthService, ReconnectRequired
from .config import get_settings
from .db import GitHubConnection, WorkflowRecord, get_session, init_db
from .graph import build_graph

_graph = None
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _graph
    await init_db()
    _graph = build_graph()
    yield


app = FastAPI(
    title="Secure Agentic Issue Resolution",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/oauth/connect")
async def oauth_connect(session: AsyncSession = Depends(get_session)):
    settings = get_settings()
    if not settings.github_app_client_id or not settings.github_app_client_secret:
        raise HTTPException(503, "GitHub App OAuth is not configured")
    return RedirectResponse(await GitHubAuthService(session).authorization_url())


@app.get("/oauth/callback")
async def oauth_callback(
    code: str, state: str, session: AsyncSession = Depends(get_session)
):
    try:
        login, handoff = await GitHubAuthService(session).complete(code, state)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    # One-time, short-lived opaque handoff; OAuth access/refresh tokens never reach UI.
    connection_result = await session.execute(
        select(GitHubConnection).where(GitHubConnection.login == login)
    )
    connection = connection_result.scalar_one()
    response = RedirectResponse(f"{get_settings().streamlit_url}/?handoff={handoff}")
    response.set_cookie(
        "issue_agent_session",
        _issue_session_token(connection.github_user_id),
        max_age=60 * 60 * 8,
        httponly=True,
        secure=get_settings().app_base_url.startswith("https://"),
        samesite="lax",
        path="/",
    )
    return response


class HandoffRequest(BaseModel):
    handoff: str = Field(min_length=30, max_length=200)


