"""Application credentials for integrated AI apps."""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

_NAME = "ck_credentials_role_asset"


def upgrade() -> None:
    op.drop_constraint(_NAME, "credentials", type_="check")
    op.create_check_constraint(
        _NAME,
        "credentials",
        "(role IN ('agent', 'application') AND asset_id IS NOT NULL) "
        "OR (role = 'operator' AND asset_id IS NULL)",
    )


def downgrade() -> None:
    # Fails if application credentials exist, rather than deleting them silently.
    op.drop_constraint(_NAME, "credentials", type_="check")
    op.create_check_constraint(
        _NAME,
        "credentials",
        "(role = 'agent' AND asset_id IS NOT NULL) "
        "OR (role = 'operator' AND asset_id IS NULL)",
    )
