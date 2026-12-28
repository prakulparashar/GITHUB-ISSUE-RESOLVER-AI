from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://agent:agent@localhost:5432/agent"
    app_base_url: str = "http://localhost:8000"
    streamlit_url: str = "http://localhost:8501"
    github_app_client_id: str = ""
    github_app_client_secret: str = ""
    github_app_id: str = ""
    github_app_private_key_path: str = ""
    github_mcp_command: str = "docker"
    github_mcp_args: str = "run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server"
    github_mcp_auth_mode: str = "user_access_token"
    github_mcp_token_env: str = "GITHUB_PERSONAL_ACCESS_TOKEN"
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    token_encryption_key: str = ""
    oauth_state_ttl_seconds: int = 600
    sandbox_image: str = "issue-agent-python-sandbox:0.1"
    javascript_sandbox_image: str = "issue-agent-javascript-sandbox:0.1"
    sandbox_timeout_seconds: int = 300
    sandbox_memory_limit: str = "1g"
    sandbox_cpu_count: int = 2
    sandbox_pids_limit: int = 128
    max_patch_bytes: int = 200_000
    max_changed_files: int = 30


@lru_cache
def get_settings() -> Settings:
    return Settings()

