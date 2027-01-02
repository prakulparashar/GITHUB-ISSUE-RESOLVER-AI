"""GitHub MCP and backend API adapter. MCP tool names are discovered at runtime."""

import asyncio
import json
import shlex
from contextlib import AsyncExitStack
from typing import Any
import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from .config import get_settings


class GitHubService:
    def __init__(self, access_token: str):
        self._token = access_token
        self.settings = get_settings()

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def _api(self, method: str, path: str, **kwargs):
        async with httpx.AsyncClient(
            base_url="https://api.github.com", timeout=30
        ) as client:
            response = await client.request(
                method, path, headers=self._headers(), **kwargs
            )
            response.raise_for_status()
            return response.json() if response.content else None

    async def current_user(self) -> dict[str, Any]:
        return await self._api("GET", "/user")

    async def discover_mcp_tools(self) -> list[dict[str, Any]]:
        """Start configured MCP server and return discovered tools; never expose token to graph."""
        if self.settings.github_mcp_auth_mode not in {"user_access_token", "none"}:
            raise RuntimeError("Unsupported MCP auth mode")
        env = {}
        if self.settings.github_mcp_auth_mode == "user_access_token":
            env[self.settings.github_mcp_token_env] = self._token
        command_parts = shlex.split(self.settings.github_mcp_args)
        server = StdioServerParameters(
            command=self.settings.github_mcp_command,
            args=command_parts,
            env=env or None,
        )
        async with AsyncExitStack() as stack:
            read, write = await stack.enter_async_context(stdio_client(server))
            session = await stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            result = await session.list_tools()
            return [
                {
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.inputSchema,
                }
                for t in result.tools
            ]

    async def mcp_call(self, tool_name: str, arguments: dict[str, Any]) -> str:         #Discover names before use; creates a short-lived tool session.
        env = (
            {self.settings.github_mcp_token_env: self._token}
            if self.settings.github_mcp_auth_mode == "user_access_token"
            else None
        )
        server = StdioServerParameters(
            command=self.settings.github_mcp_command,
            args=shlex.split(self.settings.github_mcp_args),
            env=env,
        )
        async with AsyncExitStack() as stack:
            read, write = await stack.enter_async_context(stdio_client(server))
            session = await stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            available = await session.list_tools()
            names = {tool.name for tool in available.tools}
            if tool_name not in names:
                raise ValueError(f"MCP tool not discovered: {tool_name}")
            result = await session.call_tool(tool_name, arguments)
            return "\n".join(c.text for c in result.content if getattr(c, "text", None))

    async def issue_bundle(self, issue_url: str) -> dict[str, Any]: #main function which fetched mcp tools from github mcp server , or uses API to fetch the repo and issue, this function is called in graph.py to populate the issue_bundle field of the graph state 
        owner, repo, number = parse_issue_url(issue_url)
        try:
            tools = await self.discover_mcp_tools()
        except Exception:
            # The selected server may not support user tokens or may be unavailable; REST is the secure fallback.
            tools = []
        # MCP servers differ in tool naming and input schemas; prefer tools that can fetch issues.
        issue_tool = _select_tool(tools, ("issue", "get_issue", "issue_read"))
        repo_tool = _select_tool(
            tools, ("repository", "repo_info", "get_file_contents")
        )
        if issue_tool:
            try:
                args = _arguments_for(issue_tool, owner, repo, number)
                raw = await self.mcp_call(issue_tool["name"], args)
                try:
                    issue = json.loads(raw)
                except json.JSONDecodeError:
                    issue = {"raw": raw}
            except Exception:
                issue = await self._api("GET", f"/repos/{owner}/{repo}/issues/{number}")
        else:
            issue = await self._api("GET", f"/repos/{owner}/{repo}/issues/{number}")
        comments = await self._api(
            "GET",
            f"/repos/{owner}/{repo}/issues/{number}/comments",
            params={"per_page": 100},
        )
        repository = await self._api("GET", f"/repos/{owner}/{repo}")
        return {
            "owner": owner,
            "repo": repo,
            "number": number,
            "issue": issue,
            "comments": comments,
            "repository": repository,
            "mcp_tools": [x["name"] for x in tools],
            "mcp_repo_tool_available": bool(repo_tool),
        }


def parse_issue_url(url: str) -> tuple[str, str, int]: #it extracts fields like owner, repo, number from the URL
    from urllib.parse import urlparse

    parsed = urlparse(url)
    parts = parsed.path.strip("/").split("/")
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() not in {"github.com", "www.github.com"}
        or len(parts) != 4
        or parts[2] != "issues"
    ):
        raise ValueError(
            "Provide a public github.com/{owner}/{repo}/issues/{number} URL"
        )
    if not all(parts[:2]) or not parts[3].isdigit():
        raise ValueError("Invalid GitHub issue URL")
    return parts[0], parts[1], int(parts[3])


def _select_tool(tools: list[dict[str, Any]], terms: tuple[str, ...]):
    for tool in tools:
        key = (tool["name"] + " " + (tool.get("description") or "")).lower()
        if any(term in key for term in terms):
            return tool
    return None


def _arguments_for(
    tool: dict[str, Any], owner: str, repo: str, number: int
) -> dict[str, Any]:
    props = (tool.get("inputSchema") or {}).get("properties", {})
    args: dict[str, Any] = {}
    for key in props:
        low = key.lower()
        if "owner" in low:
            args[key] = owner
        elif low in {"repo", "repository"} or "repository" in low:
            args[key] = repo
        elif "issue" in low and ("number" in low or low.endswith("_number")):
            args[key] = number
        elif low in {"number", "issue_number"}:
            args[key] = number
    return args
