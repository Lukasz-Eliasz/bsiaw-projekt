"""role uzytkownikow (RBAC) i blokowanie kont

Wszystkie istniejace konta dostaja role "user". Pierwszego administratora nadaje sie
poleceniem `flask set-role <email> admin` (opis w README).

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-12 14:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.add_column(sa.Column("role", sa.String(length=20), server_default="user", nullable=False))
        batch_op.add_column(sa.Column("is_blocked", sa.Boolean(), server_default="false", nullable=False))
        batch_op.create_check_constraint("ck_users_role", "role IN ('user', 'moderator', 'admin')")


def downgrade():
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_constraint("ck_users_role", type_="check")
        batch_op.drop_column("is_blocked")
        batch_op.drop_column("role")
