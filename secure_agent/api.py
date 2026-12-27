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


@app.post("/oauth/handoff")
async def oauth_handoff(
    body: HandoffRequest, session: AsyncSession = Depends(get_session)
):
    try:
        user_id = await GitHubAuthService(session).consume_handoff(body.handoff)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    result = await session.execute(
        select(GitHubConnection).where(GitHubConnection.github_user_id == user_id)
    )
    connection = result.scalar_one()
    # The browser also holds a separate HttpOnly session cookie; GitHub tokens remain server-side.
    session_token = _issue_session_token(user_id)
    return {"login": connection.login, "session_token": session_token}


class StartRequest(BaseModel):
    issue_url: HttpUrl


class ReviewRequest(BaseModel):
    decision: str = Field(pattern="^(approve|reject)$")


async def _session_user(authorization: str | None = Header(default=None)) -> int: #loads and verifies the token created by _issue_session_token()
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Connect GitHub")
    from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

    serializer = URLSafeTimedSerializer(
        get_settings().token_encryption_key, salt="ui-session"
    )
    try:
        payload = serializer.loads(authorization[7:], max_age=60 * 60 * 8) #.loads() returns the original payload after verifying expiry
        return int(payload["uid"])
    except (BadSignature, SignatureExpired, KeyError, ValueError) as exc:
        raise HTTPException(401, "Session expired; reconnect GitHub") from exc


def _issue_session_token(user_id: int) -> str:  #issues the app session token used by streamlit
    import secrets
    from itsdangerous import URLSafeTimedSerializer

    serializer = URLSafeTimedSerializer(
        get_settings().token_encryption_key, salt="ui-session"
    )
    return serializer.dumps({"uid": user_id, "nonce": secrets.token_urlsafe(24)}) #.dumps() takes python payload, serializes it and and creates a signed token using secret key


@app.get("/api/session")
async def get_ui_session(
    user_id: int = Depends(_session_user),
    session: AsyncSession = Depends(get_session),
):
    connection = await _connection_for_user(session, user_id)
    return {"login": connection.login}


@app.post("/api/workflows")
async def start_workflow(
    body: StartRequest,
    user_id: int = Depends(_session_user),
    session: AsyncSession = Depends(get_session),
):
    connection = await _connection_for_user(session, user_id)
    try:
        await GitHubAuthService(session).access_token(connection.github_user_id)
    except ReconnectRequired as exc:
        raise HTTPException(401, str(exc)) from exc
    workflow_id = str(uuid.uuid4())
    record = WorkflowRecord(
        id=workflow_id,
        owner_id=connection.github_user_id,
        issue_url=str(body.issue_url),
    )
    session.add(record)
    await session.commit()
    config = {"configurable": {"thread_id": workflow_id}}
    try:
        state = await _graph.ainvoke(
            {
                "issue_url": str(body.issue_url),
                "github_user_id": connection.github_user_id,
            },
            config=config,
        )
    except Exception as exc:
        record.status = "failed"
        await session.commit()
        logger.exception("Workflow %s failed during startup", workflow_id)
        raise HTTPException(
            400, f"Workflow could not start: {type(exc).__name__}"
        ) from exc
    record.status = (
        "pending_review"
        if "human_review" in (await _graph.aget_state(config)).next
        else state.get("status", "pending")
    )
    _save_public_state(record, state)
    await session.commit()
    # Graph state and MCP/API tokens are private to backend; project only review fields.
    return {"workflow_id": workflow_id, **_public_state(state), "status": record.status}


@app.get("/api/workflows/{workflow_id}")
async def get_workflow(
    workflow_id: str,
    user_id: int = Depends(_session_user),
    session: AsyncSession = Depends(get_session),
):
    record = await _owned_workflow(session, workflow_id, user_id)
    config = {"configurable": {"thread_id": workflow_id}}
    snapshot = await _graph.aget_state(config)
    state = snapshot.values or _load_public_state(record)
    if record.status in {"published", "merged", "rejected", "failed"}:
        status = record.status
    else:
        status = "pending_review" if "human_review" in snapshot.next else state.get("status", record.status)
    return {
        "workflow_id": workflow_id,
        **_public_state(state),
        "status": status,
    }


@app.get("/api/workflows")
async def list_workflows(
    user_id: int = Depends(_session_user),
    session: AsyncSession = Depends(get_session),
):
    connection = await _connection_for_user(session, user_id)
    rows = await session.execute(
        select(WorkflowRecord)
        .where(WorkflowRecord.owner_id == user_id)
        .order_by(WorkflowRecord.created_at.desc())
        .limit(25)
    )
    records = list(rows.scalars())

    try:
        token = await GitHubAuthService(session).access_token(user_id)
    except ReconnectRequired:
        token = None
    if token:
        from .github_service import GitHubService

        service = GitHubService(token)
        for record in records:
            config = {"configurable": {"thread_id": record.id}}
            try:
                snapshot = await _graph.aget_state(config)
                if snapshot.values:
                    _save_public_state(record, snapshot.values)
            except Exception:
                pass
            if not record.issue_title:
                try:
                    from .github_service import parse_issue_url

                    owner, repo, number = parse_issue_url(record.issue_url)
                    issue = await service._api(
                        "GET", f"/repos/{owner}/{repo}/issues/{number}"
                    )
                    record.issue_title = issue.get("title")
                    record.repository_name = f"{owner}/{repo}"
                    if record.status in {"published", "merged"}:
                        record.tests_passed = True
                except Exception:
                    pass
            if record.status == "published":
                try:
                    await _refresh_merged_pr(record, service, connection.login)
                except Exception:
                    # Keep saved history available even if GitHub cannot be checked right now.
                    logger.exception("Could not refresh merge state for workflow %s", record.id)
        await session.commit()

    return [
        {
            "workflow_id": record.id,
            "issue_url": record.issue_url,
            "issue_title": record.issue_title or "GitHub issue",
            "repository_name": record.repository_name or "Repository",
            "status": record.status,
            "created_at": record.created_at.isoformat(),
            "attempts": record.attempts,
            "tests_passed": record.tests_passed,
            "pr_url": record.pr_url,
            "compare_url": record.compare_url,
            "merged_at": record.merged_at.isoformat() if record.merged_at else None,
            "state": _load_public_state(record),
        }
        for record in records
    ]


@app.post("/api/workflows/{workflow_id}/review")
async def review_workflow(
    workflow_id: str,
    body: ReviewRequest,
    user_id: int = Depends(_session_user),
    session: AsyncSession = Depends(get_session),
):
    if body.decision not in {"approve", "reject"}:
        raise HTTPException(422, "decision must be approve or reject")
    record = await _owned_workflow(session, workflow_id, user_id)
    if record.status != "pending_review":
        raise HTTPException(409, "Workflow is not awaiting review")
    config = {"configurable": {"thread_id": workflow_id}}
    # Checkpoint approval is server initiated; never accept arbitrary graph state from client.
    try:
        result = await _graph.ainvoke(Command(resume=body.decision), config=config)
    except Exception as exc:
        from httpx import HTTPStatusError

        if isinstance(exc, PermissionError):
            raise HTTPException(403, str(exc)) from exc
        if isinstance(exc, HTTPStatusError) and exc.response.status_code == 403:
            raise HTTPException(
                403,
                "GitHub denied publishing. Grant the GitHub App Contents: Read and write permission, approve the permission update, then reconnect GitHub and approve again.",
            ) from exc
        raise
    snapshot = await _graph.aget_state(config)
    state = snapshot.values or result
    record.approved = body.decision == "approve"
    record.status = state.get(
        "status", result.get("status", "rejected" if not record.approved else "published")
    )
    _save_public_state(record, state)
    await session.commit()
    return {
        "workflow_id": workflow_id,
        "status": record.status,
        "publish_result": result.get("publish_result"),
    }


async def _connection_for_user(session: AsyncSession, user_id: int) -> GitHubConnection:
    result = await session.execute(
        select(GitHubConnection).where(GitHubConnection.github_user_id == user_id)
    )
    connection = result.scalar_one_or_none()
    if not connection:
        raise HTTPException(401, "GitHub account is not connected")
    return connection


async def _session_user(authorization: str | None = Header(default=None)) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Connect GitHub")
    from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

    serializer = URLSafeTimedSerializer(
        get_settings().token_encryption_key, salt="ui-session"
    )
    try:
        payload = serializer.loads(authorization[7:], max_age=60 * 60 * 8)
        return int(payload["uid"])
    except (BadSignature, SignatureExpired, KeyError, ValueError) as exc:
        raise HTTPException(401, "Session expired; reconnect GitHub") from exc


async def _owned_workflow(
    session: AsyncSession, workflow_id: str, user_id: int
) -> WorkflowRecord:
    result = await session.execute(
        select(WorkflowRecord).where(
            WorkflowRecord.id == workflow_id, WorkflowRecord.owner_id == user_id
        )
    )
    record = result.scalar_one_or_none()
    if not record:
        raise HTTPException(404, "Workflow not found")
    return record


def _public_state(state: dict) -> dict:
    return {
        key: state[key]
        for key in (
            "issue_bundle",
            "analysis",
            "explanation",
            "diff",
            "changed_files",
            "test_result",
            "attempts",
            "status",
            "publish_result",
        )
        if key in state
    }


def _load_public_state(record: WorkflowRecord) -> dict:
    try:
        state = json.loads(record.public_state or "{}")
        return state if isinstance(state, dict) else {}
    except (TypeError, json.JSONDecodeError):
        return {}


def _save_public_state(record: WorkflowRecord, state: dict) -> None:
    public = _public_state(state)
    public["status"] = record.status
    issue_bundle = public.get("issue_bundle") or {}
    issue = issue_bundle.get("issue") or {}
    repository = issue_bundle.get("repository") or {}
    record.public_state = json.dumps(public, ensure_ascii=False)
    if issue.get("title"):
        record.issue_title = str(issue["title"])
    if repository.get("full_name"):
        record.repository_name = str(repository["full_name"])
    record.attempts = int(public.get("attempts", record.attempts or 0))
    tests = public.get("test_result")
    if isinstance(tests, dict) and "passed" in tests:
        record.tests_passed = bool(tests["passed"])
    publish_result = public.get("publish_result") or {}
    if publish_result.get("pr_url"):
        record.pr_url = str(publish_result["pr_url"])
    if publish_result.get("compare_url"):
        record.compare_url = str(publish_result["compare_url"])


async def _refresh_merged_pr(record: WorkflowRecord, service, login: str) -> None:
    from .github_service import parse_issue_url

    issue_owner, repo, issue_number = parse_issue_url(record.issue_url)
    pr_url = record.pr_url
    pull = None
    if pr_url:
        parts = urlparse(pr_url).path.strip("/").split("/")
        if len(parts) == 4 and parts[2] == "pull" and parts[3].isdigit():
            pull = await service._api(
                "GET", f"/repos/{parts[0]}/{parts[1]}/pulls/{parts[3]}"
            )
    else:
        branch = f"agent/issue-{issue_number}-fix"
        matches = await service._api(
            "GET",
            f"/repos/{issue_owner}/{repo}/pulls",
            params={"state": "all", "head": f"{login}:{branch}", "per_page": 100},
        )
        if matches:
            pull = matches[0]
            record.pr_url = pull.get("html_url")

    if not pull:
        return
    merged_at = pull.get("merged_at")
    if merged_at:
        record.merged_at = datetime.fromisoformat(merged_at.replace("Z", "+00:00"))
        record.status = "merged"
        state = _load_public_state(record)
        state["status"] = "merged"
        publish_result = state.setdefault("publish_result", {})
        publish_result["pr_url"] = record.pr_url
        _save_public_state(record, state)
