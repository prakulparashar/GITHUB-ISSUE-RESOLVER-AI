"""GitHub App user authorization, encrypted token storage, and refresh."""

import base64
import hashlib
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from cryptography.fernet import Fernet
import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from .config import get_settings
from .db import GitHubConnection, OAuthState, OAuthHandoff


class ReconnectRequired(RuntimeError):
    pass


class GitHubAuthService:
    """Keep OAuth and token lifecycle away from UI, LLM, graph and sandbox."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.settings = get_settings()

    def _cipher(self) -> Fernet: #uses TOKEN_ENCRYPTION_KEY in env to create and encryption tool
        key = self.settings.token_encryption_key
        if not key:
            raise RuntimeError("TOKEN_ENCRYPTION_KEY must be configured")
        try:
            return Fernet(key.encode()) #creates an object that can encrypt and decrypt data using that key.
        except Exception as exc:
            raise RuntimeError(
                "TOKEN_ENCRYPTION_KEY must be a valid Fernet key"
            ) from exc

    async def create_state(self) -> str:
        raw = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        expiry = datetime.now(timezone.utc) + timedelta(
            seconds=self.settings.oauth_state_ttl_seconds
        )
        await self.session.execute(
            delete(OAuthState).where(OAuthState.expires_at < datetime.now(timezone.utc))
        )
        self.session.add(OAuthState(state_hash=digest, expires_at=expiry))
        await self.session.commit()
        return raw

    async def consume_state(self, raw: str) -> None:
        digest = hashlib.sha256(raw.encode()).hexdigest()
        result = await self.session.execute(
            select(OAuthState).where(OAuthState.state_hash == digest).with_for_update()
        )
        record = result.scalar_one_or_none()
        if not record or record.expires_at <= datetime.now(timezone.utc):
            if record:
                await self.session.delete(record)
                await self.session.commit()
            raise ValueError("Invalid or expired OAuth state")
        await self.session.delete(record)
        await self.session.commit()

    async def authorization_url(self) -> str:
        state = await self.create_state() #creating temp. OAuth state , kind of like a token 
        from urllib.parse import urlencode

        query = urlencode(
            {
                "client_id": self.settings.github_app_client_id,
                "redirect_uri": f"{self.settings.app_base_url}/oauth/callback",
                "state": state,
                "allow_signup": "true",
            }
        )
        return f"https://github.com/login/oauth/authorize?{query}"

    async def complete(self, code: str, state: str) -> tuple[str, str]:
        await self.consume_state(state)
        async with httpx.AsyncClient(timeout=20) as client:
            token_response = await client.post(
                "https://github.com/login/oauth/access_token", #github endpoint used to get access tokens in return of temporary auth codes
                json={
                    "client_id": self.settings.github_app_client_id,
                    "client_secret": self.settings.github_app_client_secret,
                    "code": code,
                    "redirect_uri": f"{self.settings.app_base_url}/oauth/callback",
                },
                headers={"Accept": "application/json"},
            )
            token_response.raise_for_status()
            tokens = token_response.json()
            if "error" in tokens or not tokens.get("access_token"):
                raise ValueError("GitHub authorization failed")
            profile_response = await client.get(
                "https://api.github.com/user", #returns the GitHub profile for the person whose access token is sent with the request.
                headers={
                    "Authorization": f"Bearer {tokens['access_token']}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            profile_response.raise_for_status()
            profile = profile_response.json()
        cipher = self._cipher()              #first function above, used to create encryption tool
        user_id = int(profile["id"])
        result = await self.session.execute(
            select(GitHubConnection).where(GitHubConnection.github_user_id == user_id) #firstly the correct row in githubconnections table is selected
        )
        connection = result.scalar_one_or_none() #then the connection variable stores the row object 
        expires = _expiry(tokens.get("expires_in"))
        refresh_expires = _expiry(tokens.get("refresh_token_expires_in"))
        encrypted_access = cipher.encrypt(tokens["access_token"].encode())
        encrypted_refresh = (
            cipher.encrypt(tokens["refresh_token"].encode())
            if tokens.get("refresh_token")
            else None
        )
        if connection is None: #if the user has no record yet (if connection doesn't exist (line 112))
            connection = GitHubConnection(
                github_user_id=user_id,
                login=profile["login"],
                access_token_ciphertext=encrypted_access,
                refresh_token_ciphertext=encrypted_refresh,
                access_expires_at=expires,
                refresh_expires_at=refresh_expires,
            )
            self.session.add(connection)
        else:                  #if the user has a record, update the values  note:SQLAlchemy is used, it converts the code into DML. 
            connection.login = profile["login"]
            connection.access_token_ciphertext = encrypted_access
            connection.refresh_token_ciphertext = encrypted_refresh
            connection.access_expires_at = expires
            connection.refresh_expires_at = refresh_expires
            connection.updated_at = datetime.now(timezone.utc)
        await self.session.commit()
        handoff = secrets.token_urlsafe(32)
        await self.session.execute(
            delete(OAuthHandoff).where(
                OAuthHandoff.expires_at < datetime.now(timezone.utc)
            )
        )
        self.session.add(
            OAuthHandoff(
                token_hash=hashlib.sha256(handoff.encode()).hexdigest(),
                github_user_id=user_id,
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=2),
            )
        )
        await self.session.commit()
        return profile["login"], handoff

#handoff is one time auth ticket, it is sent when github redirects us to our app, it is used for auth at that moment only and then is no longer required 
    async def consume_handoff(self, handoff: str) -> int: #This method checks a handoff value, uses it once to find the GitHub user, then deletes it.
        digest = hashlib.sha256(handoff.encode()).hexdigest()
        result = await self.session.execute( #search for it in DB
            select(OAuthHandoff)
            .where(OAuthHandoff.token_hash == digest)
            .with_for_update()
        )
        record = result.scalar_one_or_none()
        if not record or record.expires_at <= datetime.now(timezone.utc): #raise exception if not found or expired
            raise ValueError("Invalid or expired connection handoff")
        user_id = record.github_user_id
        await self.session.delete(record) #deletion
        await self.session.commit()
        return user_id

    async def access_token(self, github_user_id: int) -> str:
        result = await self.session.execute(
            select(GitHubConnection).where(
                GitHubConnection.github_user_id == github_user_id
            )
        )
        conn = result.scalar_one_or_none()
        if not conn:
            raise ReconnectRequired("Connect your GitHub account")
        now = datetime.now(timezone.utc)
        if conn.access_expires_at and conn.access_expires_at <= now + timedelta(
            minutes=1
        ):
            if not conn.refresh_token_ciphertext or (
                conn.refresh_expires_at and conn.refresh_expires_at <= now
            ):
                raise ReconnectRequired(
                    "GitHub authorization expired; reconnect your account"
                )
            cipher = self._cipher()
            refresh = cipher.decrypt(conn.refresh_token_ciphertext).decode()
            async with httpx.AsyncClient(timeout=20) as client:
                response = await client.post(
                    "https://github.com/login/oauth/access_token",
                    json={
                        "client_id": self.settings.github_app_client_id,
                        "client_secret": self.settings.github_app_client_secret,
                        "grant_type": "refresh_token",
                        "refresh_token": refresh,
                    },
                    headers={"Accept": "application/json"},
                )
                response.raise_for_status()
                tokens = response.json()
            if not tokens.get("access_token"):
                raise ReconnectRequired(
                    "GitHub refresh token was revoked; reconnect your account"
                )
            conn.access_token_ciphertext = cipher.encrypt(
                tokens["access_token"].encode()
            )
            if tokens.get("refresh_token"):
                conn.refresh_token_ciphertext = cipher.encrypt(
                    tokens["refresh_token"].encode()
                )
            conn.access_expires_at = _expiry(tokens.get("expires_in"))
            conn.refresh_expires_at = (
                _expiry(tokens.get("refresh_token_expires_in"))
                or conn.refresh_expires_at
            )
            conn.updated_at = now
            await self.session.commit()
        return self._cipher().decrypt(conn.access_token_ciphertext).decode()


def _expiry(seconds: Any) -> datetime | None:
    return (
        datetime.now(timezone.utc) + timedelta(seconds=int(seconds))
        if seconds
        else None
    )
