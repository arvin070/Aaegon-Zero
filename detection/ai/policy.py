"""Deny-by-default policy for AI agent actions."""

import posixpath
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Self
from urllib.parse import unquote, urlsplit

from pydantic import Field, StringConstraints, model_validator

from shared.ai import ActionRequest, ActionResource, Authorization, Finding, OpaqueId
from shared.events import AssetId, Contract, ShortText, ThreatCategory

Domain = Annotated[
    str,
    StringConstraints(pattern=r"^([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$", max_length=253),
]
HostPattern = Annotated[
    str,
    StringConstraints(
        pattern=r"^(\*\.)?([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$", max_length=255
    ),
]
AbsolutePath = Annotated[
    str, StringConstraints(pattern=r"^/[^\x00]*$", max_length=4096)
]


def _normal_path(value: str) -> str | None:
    """Return a normalized absolute path, or None if it is not safe to compare."""
    if not value.startswith("/") or "\x00" in value or ".." in value.split("/"):
        return None
    # normpath keeps exactly two leading slashes, so reduce them first.
    return posixpath.normpath("/" + value.lstrip("/"))


class ToolPolicy(Contract):
    name: OpaqueId
    requires_approval: bool = True
    urls: tuple[HostPattern, ...] = ()
    paths: tuple[AbsolutePath, ...] = ()
    identifiers: tuple[ShortText, ...] = ()

    @model_validator(mode="after")
    def check_paths(self) -> Self:
        if any(_normal_path(path) is None for path in self.paths):
            raise ValueError("paths must be absolute and must not contain '..'")
        return self

    def allows(self, resource: ActionResource) -> bool:
        match resource.type:
            case "url":
                return self._allows_url(resource.value)
            case "path":
                return self._allows_path(resource.value)
            case "identifier":
                return resource.value in self.identifiers

    def _allows_url(self, value: str) -> bool:
        # URL parsers treat these characters differently, so never trust such a URL.
        if "\\" in value or any(char.isspace() or ord(char) < 32 for char in value):
            return False
        try:
            url = urlsplit(value)
            port = url.port
        except ValueError:
            return False
        host = url.hostname
        if url.scheme != "https" or not host or "@" in url.netloc:
            return False
        if port not in (None, 443) or not host.isascii() or unquote(host) != host:
            return False
        return any(
            host.endswith(pattern[1:]) if pattern.startswith("*.") else host == pattern
            for pattern in self.urls
        )

    def _allows_path(self, value: str) -> bool:
        path = _normal_path(value)
        if path is None:
            return False
        for allowed in self.paths:
            base = _normal_path(allowed)
            # The slash stops /srv/app from also allowing /srv/app-private.
            if base is not None and (
                path == base or path.startswith(base.rstrip("/") + "/")
            ):
                return True
        return False

    @property
    def needs_resources(self) -> bool:
        return bool(self.urls or self.paths or self.identifiers)


class AgentPolicy(Contract):
    id: OpaqueId
    max_actions_per_minute: int = Field(default=30, ge=1, le=600)
    tools: tuple[ToolPolicy, ...] = ()

    @model_validator(mode="after")
    def check_unique(self) -> Self:
        if len({tool.name for tool in self.tools}) != len(self.tools):
            raise ValueError("tool names must be unique for each agent")
        return self


class ApplicationPolicy(Contract):
    asset_id: AssetId
    agents: tuple[AgentPolicy, ...] = ()

    @model_validator(mode="after")
    def check_unique(self) -> Self:
        if len({agent.id for agent in self.agents}) != len(self.agents):
            raise ValueError("agent IDs must be unique for each application")
        return self


class AIPolicy(Contract):
    version: ShortText
    protected_domains: tuple[Domain, ...] = ()
    blocked_domains: tuple[Domain, ...] = ()
    applications: tuple[ApplicationPolicy, ...] = ()

    @model_validator(mode="after")
    def check_unique(self) -> Self:
        ids = {application.asset_id for application in self.applications}
        if len(ids) != len(self.applications):
            raise ValueError("application asset IDs must be unique")
        return self

    def agent(self, asset_id: str, agent_id: str) -> AgentPolicy | None:
        return next(
            (
                agent
                for application in self.applications
                if application.asset_id == asset_id
                for agent in application.agents
                if agent.id == agent_id
            ),
            None,
        )


def load_policy(path: Path) -> AIPolicy:
    return AIPolicy.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))


@dataclass(frozen=True, slots=True)
class PolicyResult:
    authorization: Authorization
    finding: Finding | None = None


def denied(rule_id: str, title: str, strength: float, detail: str) -> PolicyResult:
    return PolicyResult(
        Authorization.DENIED,
        Finding(
            rule_id=rule_id,
            category=ThreatCategory.UNAUTHORIZED_AI_ACTION,
            title=title,
            strength=strength,
            detail=detail,
        ),
    )


def authorize(agent: AgentPolicy | None, request: ActionRequest) -> PolicyResult:
    # Details leave out tool and resource values, which may contain private data.
    if agent is None:
        return denied(
            "ACT-001",
            "Unknown AI agent",
            0.8,
            "This agent is not in the application's policy.",
        )
    tool = next((tool for tool in agent.tools if tool.name == request.tool), None)
    if tool is None:
        return denied(
            "ACT-002",
            "AI agent used a tool it is not allowed to use",
            0.9,
            f"The requested tool is not allowed for agent {agent.id}.",
        )
    if tool.needs_resources and not request.resources:
        return denied(
            "ACT-003",
            "AI agent action is missing its resources",
            0.6,
            f"{tool.name} is limited to certain resources, but none were listed.",
        )
    outside = sum(not tool.allows(resource) for resource in request.resources)
    if outside:
        return denied(
            "ACT-004",
            "AI agent tried to use a resource it is not allowed to use",
            0.9,
            f"{outside} of {len(request.resources)} resources are not allowed "
            f"for {tool.name}.",
        )
    if tool.requires_approval:
        return PolicyResult(Authorization.APPROVAL_REQUIRED)
    return PolicyResult(Authorization.ALLOWED)
