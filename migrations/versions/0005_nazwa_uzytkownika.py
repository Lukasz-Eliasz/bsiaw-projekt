"""nazwa uzytkownika widoczna zamiast adresu e-mail

Istniejace konta dostaja nazwe z czesci adresu przed "@" (tylko dozwolone
znaki), a w razie kolizji z dopisana liczba. Uzytkownik moze ja zmienic
na stronie konta.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-05 19:45:00.000000

"""
import re

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

# Kopia regul z app/forms.py: migracja nie importuje kodu aplikacji,
# zeby dzialala tak samo niezaleznie od jego pozniejszych zmian.
_MAX = 30
_RESERVED = {
    "admin", "administrator", "administracja", "root", "moderator", "mod",
    "support", "pomoc", "system", "bsiaw", "forum", "anonim",
}


def _base_name(email: str) -> str:
    local = email.split("@", 1)[0]
    name = re.sub(r"[^A-Za-z0-9_.-]", "", local)
    name = re.sub(r"^[^A-Za-z0-9]+", "", name)[: _MAX - 4]
    if len(name) < 3 or name.lower() in _RESERVED:
        name = f"uzytkownik_{name}" if name else "uzytkownik"
        name = name[: _MAX - 4]
    return name


def upgrade():
    op.add_column("users", sa.Column("username", sa.String(length=30), nullable=True))

    conn = op.get_bind()
    users = sa.table(
        "users",
        sa.column("id", sa.Integer),
        sa.column("email", sa.String),
        sa.column("username", sa.String),
    )
    taken = set()
    for user_id, email in conn.execute(sa.select(users.c.id, users.c.email).order_by(users.c.id)):
        base = _base_name(email)
        name, suffix = base, 2
        while name.lower() in taken:
            name = f"{base}{suffix}"
            suffix += 1
        taken.add(name.lower())
        conn.execute(users.update().where(users.c.id == user_id).values(username=name))

    op.alter_column("users", "username", existing_type=sa.String(length=30), nullable=False)
    op.create_index(
        "uq_users_username_lower", "users", [sa.text("lower(username)")], unique=True
    )


def downgrade():
    op.drop_index("uq_users_username_lower", table_name="users")
    op.drop_column("users", "username")
