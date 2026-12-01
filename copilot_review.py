"""Optional Python 3.11+ SDK adapter. Imported only when Copilot is selected."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from copilot import CopilotClient, RuntimeConnection
from copilot.rpc import PermissionDecisionReject
from copilot.session_events import AssistantMessageData

from review_errors import ReviewError, provider_failure


@asynccontextmanager
async def _authenticated_client(workspace: str) -> AsyncIterator[CopilotClient]:
    # The pinned SDK's empty mode disables the host keychain and uses a private COPILOT_HOME.
    source = next((name for name in ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN") if os.environ.get(name)), None)
    runtime = RuntimeConnection.for_spawned_stdio(working_directory=workspace, base_directory=workspace)
    async with CopilotClient(mode="empty", runtime=runtime) as client:
        if not (await client.get_auth_status()).is_authenticated:
            if source:
                raise ReviewError(f"copilot: {source} is set but the SDK did not authenticate. Check token expiry, "
                                  "Copilot Requests permission, account access and connectivity. No diff sent in this session.")
            raise ReviewError("copilot: no authenticated identity or exported token found in this process. "
                              "Export COPILOT_GITHUB_TOKEN in the monitor's launch environment and restart it. "
                              "The isolated runtime cannot use the desktop keychain. No diff sent in this session.")
        yield client


async def check_access(workspace: str, model: str | None) -> str:
    async with _authenticated_client(workspace) as client:
        try:
            models = await client.list_models()
        except Exception as exc:  # noqa: BLE001 -- never return provider diagnostics or credentials
            raise ReviewError(f"SDK authenticated but catalog lookup failed: {provider_failure('copilot', str(exc))}") from None
        if not models:
            raise ReviewError("copilot: SDK authenticated but the model catalog was empty; check account access")
        if model and not any(item.id == model for item in models):
            raise ReviewError("copilot: SDK authenticated, but the requested --model ID is not in this account's catalog")
        return "Copilot SDK authenticated; model catalog available. No review or inference request made."


async def review(
    report: str, instructions: str, workspace: str, model: str | None, timeout: int,
) -> tuple[str, str | None]:
    async with _authenticated_client(workspace) as client:
        try:
            async with await client.create_session(
                model=model,
                working_directory=workspace,
                config_directory=workspace,
                enable_config_discovery=False,
                instructions={"skip_custom_instructions": True},
                system_message={"mode": "replace", "content": instructions},
                tools={"available_tools": []},
                permissions={"on_request": lambda *_: PermissionDecisionReject()},
                mcp={"servers": {}, "enable_apps": False},
                skills={"enabled": False},
                extensions={"enabled": False},
                github={"interactive_user": False},
                state={"enable_cross_session_store": False},
            ) as session:
                response = await session.send_and_wait(report, timeout=timeout)
                if response and isinstance(response.data, AssistantMessageData) and not response.data.tool_requests:
                    return response.data.content, response.data.model
                return "", None
        except TimeoutError:
            raise
        except Exception as exc:  # noqa: BLE001 -- preserve the stage without exposing raw SDK diagnostics
            raise ReviewError(f"SDK authenticated but review failed: {provider_failure('copilot', str(exc))}") from None
