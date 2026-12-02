"""Versioned model storage. Published versions are never changed.

Checksums catch damaged or mixed-up files. They do not protect against someone who can
write to the model directory, so the detection service mounts it read-only.
"""

import hashlib
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from pydantic import AwareDatetime, Field

from shared.events import Contract, Sha256, ShortText

MANIFEST = "manifest.json"
ACTIVE = "active.json"
_VERSION = re.compile(r"^\d{8}T\d{12}Z$")

ModelName = Annotated[str, Field(pattern=r"^[a-z][a-z_]{0,31}$")]
Version = Annotated[str, Field(pattern=_VERSION.pattern)]


class Manifest(Contract):
    name: ModelName
    version: Version
    created_at: AwareDatetime
    feature_version: ShortText
    features: tuple[ShortText, ...]
    classes: tuple[ShortText, ...] = ()
    metrics: dict[str, float]
    training: dict[str, int | str]
    files: dict[str, Sha256]


class ActiveVersion(Contract):
    """The approved version. Without every field here, no model is loaded."""

    version: Version
    approved_by: ShortText
    approved_at: AwareDatetime


def _sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class ModelRegistry:
    def __init__(self, root: Path) -> None:
        self._root = root

    def publish(
        self,
        name: str,
        save: Callable[[Path], None],
        *,
        feature_version: str,
        features: tuple[str, ...],
        metrics: dict[str, float],
        training: dict[str, int | str],
        classes: tuple[str, ...] = (),
    ) -> str:
        """Save a new version without activating it."""
        parent = self._root / name
        parent.mkdir(parents=True, exist_ok=True)
        now = datetime.now(UTC)
        version = now.strftime("%Y%m%dT%H%M%S%fZ")
        draft = Path(tempfile.mkdtemp(prefix=".draft-", dir=parent))
        try:
            save(draft)
            manifest = Manifest(
                name=name,
                version=version,
                created_at=now,
                feature_version=feature_version,
                features=features,
                classes=classes,
                metrics=metrics,
                training=training,
                files={path.name: _sha256(path) for path in sorted(draft.iterdir())},
            )
            (draft / MANIFEST).write_text(manifest.model_dump_json(indent=2))
            # mkdtemp directories are private, but another container reads this one.
            draft.chmod(0o755)
            draft.rename(parent / version)
        except BaseException:
            shutil.rmtree(draft, ignore_errors=True)
            raise
        return version

    def activate(self, name: str, version: str, approved_by: str) -> None:
        """Use a version an administrator approved. An older one is a rollback.

        Only learning.promotion calls this, after recording the approval.
        """
        self.verify(name, version)
        target = self._root / name / ACTIVE
        draft = target.with_name(f".{ACTIVE}.tmp")
        active = ActiveVersion(
            version=version,
            approved_by=approved_by,
            approved_at=datetime.now(UTC),
        )
        draft.write_text(active.model_dump_json())
        os.replace(draft, target)

    def active_version(self, name: str) -> str | None:
        try:
            text = (self._root / name / ACTIVE).read_text()
        except FileNotFoundError:
            return None
        return ActiveVersion.model_validate_json(text).version

    def verify(self, name: str, version: str) -> tuple[Path, Manifest]:
        """Check every file against the manifest, then return the version's directory."""
        if not _VERSION.match(version):
            raise ValueError("invalid model version")
        directory = self._root / name / version
        manifest = Manifest.model_validate_json((directory / MANIFEST).read_text())
        if (manifest.name, manifest.version) != (name, version):
            raise ValueError("manifest does not match its directory")
        present = {path.name for path in directory.iterdir()} - {MANIFEST}
        if present != set(manifest.files):
            raise ValueError("model files do not match the manifest")
        for filename, expected in manifest.files.items():
            if _sha256(directory / filename) != expected:
                raise ValueError(f"checksum mismatch: {filename}")
        return directory, manifest

    def manifests(self) -> list[Manifest]:
        return [
            Manifest.model_validate_json(path.read_text())
            for path in sorted(self._root.glob(f"*/*/{MANIFEST}"))
            if _VERSION.match(path.parent.name)
        ]
