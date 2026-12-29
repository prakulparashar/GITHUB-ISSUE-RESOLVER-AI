from datetime import datetime, timezone
from sqlalchemy import DateTime, Integer, LargeBinary, String, Text, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from .config import get_settings


class Base(DeclarativeBase):
    pass


class OAuthState(Base):
    __tablename__ = "oauth_states"
    state_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class GitHubConnection(Base):
    __tablename__ = "github_connections"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    github_user_id: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    login: Mapped[str] = mapped_column(String(100))
    access_token_ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    refresh_token_ciphertext: Mapped[bytes | None] = mapped_column(
        LargeBinary, nullable=True
    )
    access_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    refresh_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class WorkflowRecord(Base):
    __tablename__ = "workflows"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[int] = mapped_column(Integer, index=True)
    issue_url: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    approved: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    issue_title: Mapped[str | None] = mapped_column(Text, nullable=True)
    repository_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    tests_passed: Mapped[bool | None] = mapped_column(nullable=True)
    pr_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    compare_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    merged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    public_state: Mapped[str] = mapped_column(Text, default="{}")


class OAuthHandoff(Base):
    __tablename__ = "oauth_handoffs"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    github_user_id: Mapped[int] = mapped_column(Integer)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


_engine = create_async_engine(get_settings().database_url, pool_pre_ping=True)
SessionLocal = async_sessionmaker(_engine, expire_on_commit=False)


async def init_db() -> None:
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # create_all does not add columns to existing installations; keep this migration
        # idempotent so local databases created by earlier project versions upgrade safely.
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now()"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS issue_title TEXT"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS repository_name VARCHAR(255)"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS tests_passed BOOLEAN"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS pr_url TEXT"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS compare_url TEXT"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS merged_at TIMESTAMPTZ"))
        await conn.execute(text("ALTER TABLE workflows ADD COLUMN IF NOT EXISTS public_state TEXT NOT NULL DEFAULT '{}'"))


async def get_session():
    async with SessionLocal() as session:
        yield session
