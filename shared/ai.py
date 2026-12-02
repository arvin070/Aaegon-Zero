"""Request and response contracts for integrated AI applications.

Submitted text is analyzed in memory and is never stored or logged.
"""

from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, StringConstraints

from shared.events import (
    AIScores,
    Contract,
    LongText,
    Score,
    Severity,
    ShortText,
    ThreatCategory,
)

MAX_TEXT_LENGTH = 32_768

# Use a random or keyed-hash ID, never an email address or name.
OpaqueId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
]
Text = Annotated[str, StringConstraints(min_length=1, max_length=MAX_TEXT_LENGTH)]


class ContentKind(StrEnum):
    USER_PROMPT = "user_prompt"
    # Web pages, files or search results added to a prompt.
    RETRIEVED_CONTENT = "retrieved_content"
    TOOL_OUTPUT = "tool_output"
    MODEL_OUTPUT = "model_output"
    # Email, chat and similar messages.
    MESSAGE = "message"
    CODE = "code"


class CodeLanguage(StrEnum):
    PYTHON = "python"
    SHELL = "shell"
    POWERSHELL = "powershell"
    JAVASCRIPT = "javascript"
    UNKNOWN = "unknown"


class ContentRequest(Contract):
    # Reuse the same ID when retrying a request, and a new one otherwise.
    request_id: UUID
    kind: ContentKind
    text: Text
    # Whoever caused this request. Needed to score automated behaviour.
    actor_id: OpaqueId | None = None
    language: CodeLanguage = CodeLanguage.UNKNOWN
    estimate_authorship: bool = False


class ActionResource(Contract):
    type: Literal["url", "path", "identifier"]
    value: Annotated[str, StringConstraints(min_length=1, max_length=4096)]


class ActionRequest(Contract):
    """Check this before every tool call an AI agent makes.

    List every resource the call would use: the platform cannot see any left out.
    """

    request_id: UUID
    agent_id: OpaqueId
    tool: OpaqueId
    resources: Annotated[tuple[ActionResource, ...], Field(max_length=20)] = ()
    # Data the call would send, checked for sensitive information.
    arguments: Text | None = None


class Authorization(StrEnum):
    ALLOWED = "allowed"
    APPROVAL_REQUIRED = "approval_required"
    DENIED = "denied"


class Recommendation(StrEnum):
    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"


class ModelState(StrEnum):
    USED = "used"
    NOT_USED = "not_used"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"


class Finding(Contract):
    rule_id: ShortText
    category: ThreatCategory
    title: ShortText
    strength: Score
    detail: LongText


class Alert(Contract):
    alert_id: UUID
    category: ThreatCategory
    severity: Severity
    risk_score: float
    confidence: Score


class Verdict(Contract):
    """Advice for the calling application, which must enforce it.

    "allow" means nothing was found, not that the content is safe. Treat errors and
    timeouts as "review", or as "block" for agent actions.
    """

    request_id: UUID
    recommendation: Recommendation
    # Set only for agent actions. Continue only if this is "allowed" and the
    # recommendation is "allow".
    authorization: Authorization | None = None
    scores: AIScores
    findings: tuple[Finding, ...]
    alerts: tuple[Alert, ...]
    models: dict[str, ModelState]
    # False if a size limit or failure meant that some content was not analyzed.
    complete: bool
