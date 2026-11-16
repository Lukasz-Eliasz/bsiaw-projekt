"""2fa kodami TOTP z aplikacji i kody zapasowe

Zastepuje kody wysylane e-mailem (migracja 0003). Konta, ktore mialy wlaczone
2FA e-mailem, maja je wylaczone: nie maja jeszcze sekretu TOTP, wiec ich
wlasciciele musza wlaczyc 2FA ponownie, skanujac kod QR.

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-16 15:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("UPDATE users SET two_factor_enabled = false")

    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_column("two_factor_code_hash")
        batch_op.drop_column("two_factor_code_expires_at")
        batch_op.drop_column("two_factor_code_sent_at")
        batch_op.add_column(sa.Column("totp_secret", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("totp_last_step", sa.BigInteger(), nullable=True))
        batch_op.add_column(sa.Column("two_factor_locked_until", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "two_factor_recovery_codes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_two_factor_recovery_codes_user_id", "two_factor_recovery_codes", ["user_id"], unique=False
    )


def downgrade():
    op.drop_index("ix_two_factor_recovery_codes_user_id", table_name="two_factor_recovery_codes")
    op.drop_table("two_factor_recovery_codes")

    op.execute("UPDATE users SET two_factor_enabled = false")
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_column("two_factor_locked_until")
        batch_op.drop_column("totp_last_step")
        batch_op.drop_column("totp_secret")
        batch_op.add_column(sa.Column("two_factor_code_sent_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("two_factor_code_expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("two_factor_code_hash", sa.String(length=64), nullable=True))
