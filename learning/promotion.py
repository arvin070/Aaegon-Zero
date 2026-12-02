"""Lists models, and promotes versions that an administrator has approved.

This is the only code that can activate a model. Promoting an older version is how to
roll back.
"""

import hashlib
import hmac
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import ModelPromotionRecord
from detection.features import FEATURE_VERSION
from detection.models.registry import MANIFEST, Manifest, ModelRegistry
from shared.events import Contract

# Each service looks for its models in its own folder.
_FAMILIES = {"detection": "", "ai": "ai", "prediction": "prediction"}
_NAMES = {
    "detection": frozenset({"isolation_forest", "autoencoder", "classifier"}),
    "ai": frozenset({"prompt_injection", "phishing", "ai_authorship"}),
    "prediction": frozenset({"temporal_gnn"}),
}


class PromotionError(ValueError):
    """The model cannot be promoted."""


class ModelView(Contract):
    family: str
    name: str
    version: str
    created_at: datetime
    active: bool
    checks_passed: bool
    metrics: dict[str, float]
    training: dict[str, int | str]
    manifest_hash: str


class ModelCatalog:
    def __init__(self, root: Path) -> None:
        self._roots = {
            family: root / folder if folder else root
            for family, folder in _FAMILIES.items()
        }

    def _registry(self, family: str, name: str) -> ModelRegistry:
        if name not in _NAMES.get(family, frozenset()):
            raise PromotionError("Unknown model")
        return ModelRegistry(self._roots[family])

    def _manifest_hash(self, manifest: Manifest, family: str) -> str:
        path = self._roots[family] / manifest.name / manifest.version / MANIFEST
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def list(self) -> list[ModelView]:
        """Return every model, newest first."""
        models: list[ModelView] = []
        for family, root in self._roots.items():
            registry = ModelRegistry(root)
            for manifest in registry.manifests():
                if manifest.name not in _NAMES[family]:
                    continue
                try:
                    active = registry.active_version(manifest.name)
                except ValidationError:
                    active = None  # It has no valid approval, so services ignore it.
                models.append(
                    ModelView(
                        family=family,
                        name=manifest.name,
                        version=manifest.version,
                        created_at=manifest.created_at,
                        active=active == manifest.version,
                        checks_passed=manifest.training.get("checks_passed") == "yes",
                        metrics=manifest.metrics,
                        training=manifest.training,
                        manifest_hash=self._manifest_hash(manifest, family),
                    )
                )
        return sorted(models, key=lambda model: model.created_at, reverse=True)

    async def promote(
        self,
        session: AsyncSession,
        family: str,
        name: str,
        version: str,
        expected_hash: str,
        actor: UUID,
        reason: str,
    ) -> ModelPromotionRecord:
        """Activate exactly the version the administrator reviewed."""
        registry = self._registry(family, name)
        try:
            _, manifest = registry.verify(name, version)
        except (OSError, ValueError):
            raise PromotionError("The model files are missing or have changed") from None
        if not hmac.compare_digest(
            self._manifest_hash(manifest, family), expected_hash
        ):
            raise PromotionError("The model has changed; review it again")
        if manifest.training.get("checks_passed") != "yes":
            raise PromotionError("The model did not pass its checks")
        if family == "detection" and manifest.feature_version != FEATURE_VERSION:
            raise PromotionError("The model uses outdated features")
        try:
            previous = registry.active_version(name)
        except ValidationError:
            previous = None
        if previous == version:
            raise PromotionError("This version is already active")

        record = ModelPromotionRecord(
            family=family,
            name=name,
            version=version,
            previous_version=previous,
            manifest_hash=expected_hash,
            actor=actor,
            reason=reason,
            created_at=datetime.now(UTC),
        )
        session.add(record)
        # Saved first, so a model is never activated if its approval cannot be saved.
        await session.flush()
        registry.activate(name, version, str(actor))
        return record
