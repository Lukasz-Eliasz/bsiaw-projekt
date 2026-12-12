from datetime import datetime

from flask_login import UserMixin
from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .extensions import db, login_manager

# Role od najmniejszych do najwiekszych uprawnien (RBAC). Kazda rola ma tez prawa
# wszystkich rol przed nia: moderator moze to, co user, admin to, co moderator.
ROLE_USER = "user"
ROLE_MODERATOR = "moderator"
ROLE_ADMIN = "admin"
ROLES = (ROLE_USER, ROLE_MODERATOR, ROLE_ADMIN)


class User(UserMixin, db.Model):
    __tablename__ = "users"
    # Baza sama odrzuci nieznana role, nawet gdyby ominieto walidacje w aplikacji.
    __table_args__ = (CheckConstraint(f"role IN {ROLES}", name="ck_users_role"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)
    # Nazwa widoczna dla innych przy przepisach i komentarzach. Adres e-mail
    # pozostaje prywatny i nie jest nigdzie pokazywany innym uzytkownikom.
    username: Mapped[str] = mapped_column(String(30), nullable=False)
    # Przechowujemy wylacznie hash Argon2id, nigdy samo haslo.
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Zwiekszany przy zmianie hasla: wszystkie wczesniejsze sesje przestaja byc wazne.
    session_version: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )

    # Weryfikacja dwuetapowa kodami TOTP z aplikacji (np. Google Authenticator).
    two_factor_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )
    # Sekret TOTP zaszyfrowany kluczem TWO_FACTOR_KEY (Fernet: AES-128-CBC + HMAC-SHA256).
    # Ustawiony juz w trakcie wlaczania, ale dziala dopiero, gdy two_factor_enabled = true.
    totp_secret: Mapped[str | None] = mapped_column(String(255))
    # Numer 30-sekundowego okna ostatnio uzytego kodu: ten sam kod nie zadziala drugi raz.
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    two_factor_failed_attempts: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )
    two_factor_locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Rola w systemie uprawnien (RBAC). Nowe konto zawsze dostaje najnizsza.
    role: Mapped[str] = mapped_column(
        String(20), default=ROLE_USER, server_default=ROLE_USER, nullable=False
    )
    # Konto zablokowane przez administratora: nie moze sie zalogowac, a jego sesje wygasaja.
    is_blocked: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )

    @property
    def is_active(self) -> bool:
        # Flask-Login nie loguje kont z is_active = False.
        return not self.is_blocked

    def has_role(self, role: str) -> bool:
        """Czy uzytkownik ma co najmniej podana role (hierarchia z ROLES)."""
        return self.role in ROLES and ROLES.index(self.role) >= ROLES.index(role)

    def get_id(self) -> str:
        # Identyfikator w ciasteczku sesji zawiera wersje sesji.
        return f"{self.id}:{self.session_version}"


# Unikalnosc nazwy bez rozrozniania wielkosci liter ("Anna" i "anna" to ta sama nazwa).
# Pilnuje jej baza, wiec dwa rownoczesne zadania nie utworza duplikatu.
Index("uq_users_username_lower", func.lower(User.username), unique=True)


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # W bazie jest tylko skrot SHA-256 tokenu; sam token zna wylacznie odbiorca linku.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class RecoveryCode(db.Model):
    """Jednorazowe kody zapasowe 2FA, na wypadek utraty telefonu."""

    __tablename__ = "two_factor_recovery_codes"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Tylko skrot HMAC-SHA256; sam kod widzi uzytkownik raz, przy generowaniu.
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Recipe(db.Model):
    __tablename__ = "recipes"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    content: Mapped[str] = mapped_column(String(5000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    author: Mapped["User"] = relationship("User", lazy="joined")


class RecipeComment(db.Model):
    __tablename__ = "recipe_comments"

    id: Mapped[int] = mapped_column(primary_key=True)
    recipe_id: Mapped[int] = mapped_column(
        ForeignKey("recipes.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("recipe_comments.id", ondelete="CASCADE"), nullable=True, index=True
    )
    content: Mapped[str] = mapped_column(String(1000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    author: Mapped["User"] = relationship("User", lazy="joined")


@login_manager.user_loader
def load_user(session_id: str) -> User | None:
    try:
        user_id, version = (int(part) for part in session_id.split(":"))
    except ValueError:
        return None
    user = db.session.get(User, user_id)
    if user is None or user.session_version != version or user.is_blocked:
        return None
    return user