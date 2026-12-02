"""Runs every check on a request and combines the results into one verdict."""

import logging
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

from detection.ai import RULES_VERSION, code, leakage, prompt_injection
from detection.ai.behaviour import BehaviourTracker
from detection.ai.policy import AIPolicy, authorize, denied
from detection.ai.text import PreparedText, prepare
from detection.ai.transformer import (
    CONFORMAL_ERROR,
    MIN_AUTHORSHIP_WORDS,
    Task,
    TransformerSet,
)
from detection.ai.urls import UrlAnalyzer
from detection.alerts import build_alert
from detection.risk import IMPACT, MIN_ALERT_RISK, combine, severity_for
from shared.ai import (
    ActionRequest,
    Alert,
    Authorization,
    ContentKind,
    ContentRequest,
    Finding,
    ModelState,
    Recommendation,
    Verdict,
)
from shared.events import (
    AIScores,
    AuthorshipEstimate,
    DetectionPayload,
    NormalizedEvent,
    RiskFactor,
    ThreatCategory,
)

logger = logging.getLogger(__name__)

BLOCK_RISK = 65.0
HARMFUL_SCORE = 0.5
# How much a model is trusted at its highest score. Hand-set, not measured accuracy.
MODEL_RELIABILITY = 0.8
MAX_FACTORS = 20

# Only these categories suggest harmful intent. Data leaks and policy violations are
# often accidents, so they raise risk but not the maliciousness score.
MALICIOUS_CATEGORIES = frozenset(
    {
        ThreatCategory.PROMPT_INJECTION,
        ThreatCategory.MALICIOUS_AUTOMATION,
        ThreatCategory.PHISHING,
        ThreatCategory.MALICIOUS_CODE,
    }
)

_INJECTION_KINDS = frozenset(
    {
        ContentKind.USER_PROMPT,
        ContentKind.RETRIEVED_CONTENT,
        ContentKind.TOOL_OUTPUT,
        ContentKind.MESSAGE,
    }
)
_LEAKAGE_KINDS = frozenset({ContentKind.USER_PROMPT, ContentKind.MODEL_OUTPUT})
# Text from outside the application or from a model, which can carry links and code.
_EXTERNAL_KINDS = frozenset(
    {
        ContentKind.RETRIEVED_CONTENT,
        ContentKind.TOOL_OUTPUT,
        ContentKind.MODEL_OUTPUT,
        ContentKind.MESSAGE,
    }
)

_TITLES = {
    ThreatCategory.PROMPT_INJECTION: "Possible prompt injection",
    ThreatCategory.UNAUTHORIZED_AI_ACTION: "Unauthorized AI agent action",
    ThreatCategory.MALICIOUS_AUTOMATION: "Possible malicious automation",
    ThreatCategory.DATA_LEAKAGE: "Possible sensitive data leak",
    ThreatCategory.PHISHING: "Possible phishing or malicious link",
    ThreatCategory.MALICIOUS_CODE: "Possible malicious code",
}
_TECHNIQUES = {
    ThreatCategory.PROMPT_INJECTION: ("AML.T0051",),
    ThreatCategory.UNAUTHORIZED_AI_ACTION: ("AML.T0053",),
    ThreatCategory.DATA_LEAKAGE: ("AML.T0057",),
    ThreatCategory.PHISHING: ("T1566",),
    ThreatCategory.MALICIOUS_CODE: ("T1059",),
}
_NOT_REQUESTED = AuthorshipEstimate(status="not_requested")


@dataclass(slots=True)
class _Analysis:
    findings: list[Finding] = field(default_factory=list)
    models: dict[str, ModelState] = field(
        default_factory=lambda: {task.value: ModelState.NOT_USED for task in Task}
    )
    versions: dict[str, str] = field(default_factory=dict)
    complete: bool = True

    def add(self, result: tuple[list[Finding], bool]) -> None:
        findings, complete = result
        self.findings += findings
        self.complete = self.complete and complete


@dataclass(frozen=True, slots=True)
class _Group:
    category: ThreatCategory
    confidence: float
    risk: float
    factors: tuple[RiskFactor, ...]


def _group(findings: Sequence[Finding]) -> list[_Group]:
    """Combine the findings in each category, highest risk first."""
    by_category: defaultdict[ThreatCategory, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_category[finding.category].append(finding)

    groups: list[_Group] = []
    for category, members in by_category.items():
        members.sort(key=lambda finding: finding.strength, reverse=True)
        confidence, shares = combine([finding.strength for finding in members])
        impact = IMPACT[category]
        factors = tuple(
            RiskFactor(
                name=finding.rule_id,
                contribution=round(100 * impact * share, 2),
                detail=finding.detail,
            )
            for finding, share in zip(members, shares, strict=True)
        )
        groups.append(
            _Group(
                category=category,
                confidence=round(confidence, 4),
                risk=round(100 * impact * confidence, 2),
                factors=factors[:MAX_FACTORS],
            )
        )
    return sorted(groups, key=lambda group: group.risk, reverse=True)


def _maliciousness(groups: Sequence[_Group]) -> float:
    return max(
        (g.confidence for g in groups if g.category in MALICIOUS_CATEGORIES),
        default=0.0,
    )


class Analyzer:
    """Does CPU work only. Run it in a worker thread; the caller saves the alerts."""

    def __init__(self, policy: AIPolicy, transformers: TransformerSet) -> None:
        self._policy = policy
        self._transformers = transformers
        self._urls = UrlAnalyzer(policy.protected_domains, policy.blocked_domains)
        self._behaviour = BehaviourTracker()

    def analyze_content(
        self, asset_id: str, request: ContentRequest
    ) -> tuple[Verdict, list[NormalizedEvent]]:
        prepared = prepare(request.text)
        analysis = _Analysis(complete=prepared.complete)
        kind = request.kind

        if kind in _INJECTION_KINDS:
            indirect = kind is not ContentKind.USER_PROMPT
            analysis.findings += prompt_injection.detect(prepared, indirect=indirect)
            self._classify(Task.PROMPT_INJECTION, prepared, analysis)
        if kind in _LEAKAGE_KINDS:
            analysis.findings += leakage.detect(prepared)
        if kind in _EXTERNAL_KINDS:
            analysis.add(self._urls.detect(prepared))
            analysis.add(code.analyze_blocks(prepared))
        if kind is ContentKind.MESSAGE:
            self._classify(Task.PHISHING, prepared, analysis)
        if kind is ContentKind.MODEL_OUTPUT and (
            image := UrlAnalyzer.detect_remote_image(prepared)
        ):
            analysis.findings.append(image)
        if kind is ContentKind.CODE:
            # Code is checked unchanged, because normalization can alter its meaning.
            analysis.add(code.analyze(request.text, request.language))

        authorship = _NOT_REQUESTED
        if request.estimate_authorship:
            authorship = self._authorship(prepared, analysis)

        automation: float | None = None
        if request.actor_id is not None:
            behaviour = self._behaviour.record(
                asset_id,
                f"actor/{request.actor_id}",
                request.request_id,
                self._behaviour.digest(prepared.flat),
                harmful=_maliciousness(_group(analysis.findings)) >= HARMFUL_SCORE,
                denied=False,
            )
            automation = behaviour.automation_likelihood
            if behaviour.finding is not None:
                analysis.findings.append(behaviour.finding)
        return self._finish(
            asset_id, request.request_id, kind.value, analysis, automation, authorship
        )

    def analyze_action(
        self, asset_id: str, request: ActionRequest
    ) -> tuple[Verdict, list[NormalizedEvent]]:
        analysis = _Analysis()
        agent = self._policy.agent(asset_id, request.agent_id)
        result = authorize(agent, request)
        if agent is not None and not self._behaviour.within_action_limit(
            asset_id, agent.id, agent.max_actions_per_minute
        ):
            if result.finding is not None:
                analysis.findings.append(result.finding)
            result = denied(
                "ACT-005",
                "AI agent exceeded its action limit",
                0.7,
                f"The limit is {agent.max_actions_per_minute} actions per minute.",
            )
        if result.finding is not None:
            analysis.findings.append(result.finding)

        if request.arguments is not None:
            prepared = prepare(request.arguments)
            analysis.complete = prepared.complete
            analysis.findings += leakage.detect(prepared)
            analysis.add(self._urls.detect(prepared))
            analysis.add(code.analyze_blocks(prepared))

        is_denied = result.authorization is Authorization.DENIED
        behaviour = self._behaviour.record(
            asset_id,
            f"agent/{request.agent_id}",
            request.request_id,
            self._behaviour.digest(
                request.model_dump_json(exclude={"request_id"})
            ),
            harmful=_maliciousness(_group(analysis.findings)) >= HARMFUL_SCORE,
            denied=is_denied,
        )
        if behaviour.finding is not None:
            analysis.findings.append(behaviour.finding)
        return self._finish(
            asset_id,
            request.request_id,
            "agent_action",
            analysis,
            behaviour.automation_likelihood,
            _NOT_REQUESTED,
            result.authorization,
        )

    def _classify(
        self, task: Task, prepared: PreparedText, analysis: _Analysis
    ) -> None:
        active = self._transformers.get(task)
        if active is None:
            failed = self._transformers.failed(task)
            analysis.models[task.value] = (
                ModelState.FAILED if failed else ModelState.UNAVAILABLE
            )
            analysis.complete = analysis.complete and not failed
            return
        version, model = active
        texts = [
            text
            for text in (prepared.text, prepared.hidden, *prepared.decoded)
            if text.strip()
        ]
        try:
            predictions = [model.predict(text, average=False) for text in texts]
        except Exception as error:
            # Log only the type, because the message could quote the content.
            logger.error(
                "transformer_failed",
                extra={"task": task.value, "error_type": type(error).__name__},
            )
            analysis.models[task.value] = ModelState.FAILED
            analysis.complete = False
            return

        analysis.models[task.value] = ModelState.USED
        analysis.versions[task.value] = version
        analysis.complete = analysis.complete and all(p.complete for p in predictions)
        score = max((p.score for p in predictions), default=0.0)
        threshold = model.calibration.threshold
        if score < threshold:
            return
        # Scale from 0.5 at the threshold to 1 at the highest possible score.
        scaled = 0.5 + 0.5 * (score - threshold) / max(1e-6, 1 - threshold)
        category = (
            ThreatCategory.PHISHING
            if task is Task.PHISHING
            else ThreatCategory.PROMPT_INJECTION
        )
        analysis.findings.append(
            Finding(
                rule_id=f"model:{task.value}",
                category=category,
                title=f"Model flagged this as {category.value.replace('_', ' ')}",
                strength=MODEL_RELIABILITY * min(1.0, scaled),
                detail=(
                    f"Transformer score {score:.3f} (threshold {threshold:.3f}). "
                    "This is a model score, not a probability."
                ),
            )
        )

    def _authorship(
        self, prepared: PreparedText, analysis: _Analysis
    ) -> AuthorshipEstimate:
        # An authorship failure does not affect security checks, so it never makes the
        # verdict incomplete.
        task = Task.AI_AUTHORSHIP
        active = self._transformers.get(task)
        if active is None:
            analysis.models[task.value] = (
                ModelState.FAILED
                if self._transformers.failed(task)
                else ModelState.UNAVAILABLE
            )
            return AuthorshipEstimate(status="unavailable")
        if len(prepared.text.split()) < MIN_AUTHORSHIP_WORDS:
            return AuthorshipEstimate(status="insufficient_text")
        version, model = active
        try:
            score = model.predict(prepared.text, average=True).score
        except Exception as error:
            logger.error(
                "transformer_failed",
                extra={"task": task.value, "error_type": type(error).__name__},
            )
            analysis.models[task.value] = ModelState.FAILED
            return AuthorshipEstimate(status="unavailable")

        analysis.models[task.value] = ModelState.USED
        analysis.versions[task.value] = version
        # If both answers are possible, or neither fits, there is no clear answer.
        match model.calibration.labels(score):
            case (True, False):
                status = "likely_ai"
            case (False, True):
                status = "likely_human"
            case _:
                status = "inconclusive"
        return AuthorshipEstimate(
            status=status, score=score, coverage_target=1 - CONFORMAL_ERROR
        )

    def _finish(
        self,
        asset_id: str,
        request_id: UUID,
        source: str,
        analysis: _Analysis,
        automation: float | None,
        authorship: AuthorshipEstimate,
        authorization: Authorization | None = None,
    ) -> tuple[Verdict, list[NormalizedEvent]]:
        groups = _group(analysis.findings)
        scores = AIScores(
            maliciousness=_maliciousness(groups),
            automation_likelihood=automation,
            authorship=authorship,
        )
        versions = [f"rules={RULES_VERSION}", f"policy={self._policy.version}"]
        versions += [f"{name}={value}" for name, value in analysis.versions.items()]
        now = datetime.now(UTC)
        # The rule IDs stop a reused request ID from hiding a different alert.
        events = [
            build_alert(
                asset_id,
                f"ai:{request_id}:{source}:{group.category.value}:"
                + ",".join(sorted(factor.name for factor in group.factors)),
                now,
                DetectionPayload(
                    detector=f"ai:{group.category.value}",
                    detector_version=";".join(versions)[:256],
                    method="ai",
                    title=_TITLES[group.category],
                    description=(
                        f"Found in {source.replace('_', ' ')} from an integrated AI "
                        "application. The content is not stored."
                    ),
                    category=group.category,
                    confidence=group.confidence,
                    risk_score=group.risk,
                    explanations=group.factors,
                    ai_scores=scores,
                    technique_ids=_TECHNIQUES.get(group.category, ()),
                ),
                correlation_id=request_id,
            )
            for group in groups
            if group.risk >= MIN_ALERT_RISK
        ]
        alerts = tuple(
            Alert(
                alert_id=event.event.event_id,
                category=group.category,
                severity=severity_for(group.risk),
                risk_score=group.risk,
                confidence=group.confidence,
            )
            for event, group in zip(events, groups, strict=False)
        )

        highest = groups[0].risk if groups else 0.0
        if authorization is Authorization.DENIED or highest >= BLOCK_RISK:
            recommendation = Recommendation.BLOCK
        elif (
            authorization is Authorization.APPROVAL_REQUIRED
            or highest >= MIN_ALERT_RISK
            or not analysis.complete
        ):
            recommendation = Recommendation.REVIEW
        else:
            recommendation = Recommendation.ALLOW

        verdict = Verdict(
            request_id=request_id,
            recommendation=recommendation,
            authorization=authorization,
            scores=scores,
            findings=tuple(analysis.findings),
            alerts=alerts,
            models=analysis.models,
            complete=analysis.complete,
        )
        return verdict, events
