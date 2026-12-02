"""Simulated defences. Each one changes a copy of the model, never a real system."""

from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from itertools import batched
from typing import Annotated, Literal

from pydantic import Field

from detection.risk import combine
from prediction.infrastructure import (
    INTERNET,
    Asset,
    Endpoint,
    Identity,
    Infrastructure,
    Label,
    Level,
)
from prediction.paths import IMPACT
from shared.events import AssetId, Contract
from twin.model import TwinModel

MAX_ENDPOINTS_PER_RULE = 50
DISRUPTION_UNCERTAINTY = 0.4


class RestrictConnection(Contract):
    type: Literal["restrict_connection"] = "restrict_connection"
    source: AssetId  # An asset ID or "internet".
    target: AssetId
    endpoint: Endpoint | Literal["any"]


class IsolateAsset(Contract):
    """Block every connection to and from an asset."""

    type: Literal["isolate_asset"] = "isolate_asset"
    asset: AssetId


class RevokeAccess(Contract):
    type: Literal["revoke_access"] = "revoke_access"
    identity: Label
    asset: AssetId


class RequireMfa(Contract):
    type: Literal["require_mfa"] = "require_mfa"
    identity: Label


class RemoveSession(Contract):
    """Stop using or storing an account's credentials on an asset."""

    type: Literal["remove_session"] = "remove_session"
    identity: Label
    asset: AssetId


class PatchVulnerability(Contract):
    type: Literal["patch_vulnerability"] = "patch_vulnerability"
    asset: AssetId
    vulnerability: Label


class DisableService(Contract):
    type: Literal["disable_service"] = "disable_service"
    asset: AssetId
    service: Label


class PlaceDecoy(Contract):
    """Place a decoy that can reveal an attacker.

    - service: near the asset. An attacker on another asset that can reach this one
      might try it.
    - credential: on the asset. An attacker with admin access there might try it.
    """

    type: Literal["place_decoy"] = "place_decoy"
    asset: AssetId
    decoy: Literal["service", "credential"]


Action = Annotated[
    RestrictConnection
    | IsolateAsset
    | RevokeAccess
    | RequireMfa
    | RemoveSession
    | PatchVulnerability
    | DisableService
    | PlaceDecoy,
    Field(discriminator="type"),
]


class ActionError(ValueError):
    """The action does not match anything in the model."""


class Disruption(Contract):
    """Estimated effect on normal work, from 0 to 100. Weights are hand-set."""

    score: float = Field(ge=0, le=100)
    low: float = Field(ge=0, le=100)
    high: float = Field(ge=0, le=100)
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TwinCase:
    """A copy of the model with some defences applied."""

    infrastructure: Infrastructure
    observed: frozenset[tuple[str, str, str]]
    decoys: tuple[PlaceDecoy, ...]


_Link = tuple[str, str, str]


def _declared_links(infrastructure: Infrastructure) -> set[_Link]:
    """List each allowed connection, expanding "any" to every service on the target."""
    links: set[_Link] = set()
    for rule in infrastructure.reachability:
        target = infrastructure.asset(rule.target)
        for endpoint in rule.endpoints:
            if endpoint != "any":
                links.add((rule.source, rule.target, endpoint))
            elif target is not None:
                links.update(
                    (rule.source, rule.target, service.endpoint)
                    for service in target.services
                )
    return links


def _identity(infrastructure: Infrastructure, identity_id: str) -> Identity | None:
    return next((i for i in infrastructure.identities if i.id == identity_id), None)


def check_action(model: TwinModel, action: Action) -> None:
    """Raise ActionError if the action would not change the original model."""
    infrastructure = model.infrastructure
    links = _declared_links(infrastructure) | {c.key for c in model.observed}

    def asset(asset_id: str) -> Asset:
        found = infrastructure.asset(asset_id)
        if found is None:
            raise ActionError(f"Unknown asset: {asset_id}")
        return found

    def identity(identity_id: str) -> Identity:
        found = _identity(infrastructure, identity_id)
        if found is None:
            raise ActionError(f"Unknown identity: {identity_id}")
        return found

    valid = True
    match action:
        case RestrictConnection():
            if action.source != INTERNET:
                asset(action.source)
            asset(action.target)
            valid = any(_blocks(action, link) for link in links)
        case IsolateAsset():
            asset(action.asset)
            valid = any(_blocks(action, link) for link in links)
        case RevokeAccess():
            asset(action.asset)
            grants = identity(action.identity).grants
            valid = any(grant.asset == action.asset for grant in grants)
        case RequireMfa():
            valid = not identity(action.identity).mfa
        case RemoveSession():
            asset(action.asset)
            valid = action.asset in identity(action.identity).sessions
        case PatchVulnerability():
            vulnerabilities = asset(action.asset).vulnerabilities
            valid = any(v.id == action.vulnerability for v in vulnerabilities)
        case DisableService():
            valid = asset(action.asset).endpoint(action.service) is not None
        case PlaceDecoy():
            asset(action.asset)
    if not valid:
        raise ActionError(f"This {action.type} action would not change the model")


def _blocks(action: RestrictConnection | IsolateAsset, link: _Link) -> bool:
    source, target, endpoint = link
    if isinstance(action, IsolateAsset):
        return action.asset in (source, target)
    return (source, target) == (action.source, action.target) and (
        action.endpoint in ("any", endpoint)
    )


def apply_actions(model: TwinModel, actions: Sequence[Action]) -> TwinCase:
    """Return a changed copy. Actions that overlap are safe to combine."""
    original = model.infrastructure
    assets = {asset.id: asset for asset in original.assets}
    identities = {identity.id: identity for identity in original.identities}
    links = _declared_links(original)
    observed = {connection.key for connection in model.observed}
    decoys: dict[tuple[str, str], PlaceDecoy] = {}

    def keep_links(keep: Callable[[_Link], bool]) -> None:
        nonlocal links, observed
        links = {link for link in links if keep(link)}
        observed = {link for link in observed if keep(link)}

    for action in actions:
        match action:
            case RestrictConnection() | IsolateAsset():
                blocking = action
                keep_links(lambda link, rule=blocking: not _blocks(rule, link))
            case RevokeAccess():
                identity = identities[action.identity]
                grants = tuple(g for g in identity.grants if g.asset != action.asset)
                identities[identity.id] = identity.model_copy(update={"grants": grants})
            case RequireMfa():
                identity = identities[action.identity]
                identities[identity.id] = identity.model_copy(update={"mfa": True})
            case RemoveSession():
                identity = identities[action.identity]
                sessions = tuple(s for s in identity.sessions if s != action.asset)
                identities[identity.id] = identity.model_copy(
                    update={"sessions": sessions}
                )
            case PatchVulnerability():
                asset = assets[action.asset]
                remaining = tuple(
                    v for v in asset.vulnerabilities if v.id != action.vulnerability
                )
                assets[asset.id] = asset.model_copy(
                    update={"vulnerabilities": remaining}
                )
            case DisableService():
                asset = assets[action.asset]
                endpoint = asset.endpoint(action.service)
                services = tuple(s for s in asset.services if s.name != action.service)
                assets[asset.id] = asset.model_copy(
                    update={
                        "services": services,
                        "vulnerabilities": tuple(
                            v
                            for v in asset.vulnerabilities
                            if v.service != action.service
                        ),
                    }
                )
                for identity in list(identities.values()):
                    grants = tuple(
                        g
                        for g in identity.grants
                        if (g.asset, g.service) != (action.asset, action.service)
                    )
                    identities[identity.id] = identity.model_copy(
                        update={"grants": grants}
                    )
                # Another service might use the same port.
                if endpoint and all(s.endpoint != endpoint for s in services):
                    closed = (asset.id, endpoint)
                    keep_links(lambda link, gone=closed: (link[1], link[2]) != gone)
            case PlaceDecoy():
                decoys[(action.asset, action.decoy)] = action

    endpoints: defaultdict[tuple[str, str], list[str]] = defaultdict(list)
    for source, target, endpoint in sorted(links):
        endpoints[(source, target)].append(endpoint)
    # Validate the changed copy again, so a mistake cannot create an invalid model.
    infrastructure = Infrastructure.model_validate(
        {
            "version": original.version,
            "reviewed_on": original.reviewed_on,
            "assets": [asset.model_dump() for asset in assets.values()],
            "identities": [identity.model_dump() for identity in identities.values()],
            "reachability": [
                {"source": source, "target": target, "endpoints": chunk}
                for (source, target), values in endpoints.items()
                for chunk in batched(values, MAX_ENDPOINTS_PER_RULE)
            ],
        }
    )
    return TwinCase(infrastructure, frozenset(observed), tuple(decoys.values()))


def _action_disruption(model: TwinModel, action: Action) -> tuple[float, str]:
    infrastructure = model.infrastructure
    observed = {connection.key for connection in model.observed}

    def impact(asset_id: str) -> float:
        asset = infrastructure.asset(asset_id)
        return IMPACT[asset.criticality] if asset else 0.0

    # Not seeing a connection does not prove that nothing uses it, so restricting an
    # unseen connection still has some cost.
    match action:
        case IsolateAsset():
            used = sum(_blocks(action, link) for link in observed)
            return (
                impact(action.asset) * (0.9 if used else 0.7),
                f"Isolating {action.asset} blocks {used} connections that were seen",
            )
        case RestrictConnection():
            used = sum(_blocks(action, link) for link in observed)
            route = f"{action.source} → {action.target} ({action.endpoint})"
            return (
                impact(action.target) * (0.6 if used else 0.2),
                f"Restricting {route} blocks {used} connections that were seen",
            )
        case DisableService():
            asset = infrastructure.asset(action.asset)
            endpoint = asset.endpoint(action.service) if asset else None
            used = sum((t, e) == (action.asset, endpoint) for _, t, e in observed)
            return (
                impact(action.asset) * (0.8 if used else 0.5),
                f"Disabling {action.service} on {action.asset} affects {used} "
                "connections that were seen",
            )
        case RevokeAccess():
            identity = _identity(infrastructure, action.identity)
            is_admin = identity is not None and any(
                grant.asset == action.asset and grant.level is Level.ADMIN
                for grant in identity.grants
            )
            return (
                impact(action.asset) * (0.4 if is_admin else 0.3),
                f"{action.identity} loses {'admin ' if is_admin else ''}access "
                f"to {action.asset}",
            )
        case RemoveSession():
            return (
                0.15 * impact(action.asset),
                f"{action.identity} can no longer be used on {action.asset}",
            )
        case RequireMfa():
            return 0.1, f"{action.identity} needs a second factor; automation may break"
        case PatchVulnerability():
            return (
                0.2 * impact(action.asset),
                f"Patching {action.asset} may need testing and a restart",
            )
        case PlaceDecoy():
            return 0.03, f"The {action.decoy} decoy near {action.asset} needs upkeep"


def estimate_disruption(model: TwinModel, actions: Sequence[Action]) -> Disruption:
    estimates = [_action_disruption(model, action) for action in actions]
    total, _ = combine([value for value, _ in estimates])
    score = 100 * total
    return Disruption(
        score=round(score, 2),
        low=round(score * (1 - DISRUPTION_UNCERTAINTY), 2),
        high=round(min(100.0, score * (1 + DISRUPTION_UNCERTAINTY)), 2),
        reasons=tuple(reason for _, reason in estimates),
    )
