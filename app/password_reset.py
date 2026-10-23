import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import select, update

from .extensions import db
from .models import PasswordResetToken, User
from .timeutil import as_utc, utcnow

TOKEN_LIFETIME = timedelta(minutes=15)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_token(user: User) -> str:
    """Tworzy nowy token i uniewaznia wszystkie wczesniejsze, niewykorzystane tokeny uzytkownika."""
    now = utcnow()
    db.session.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
        .values(used_at=now)
    )
    token = secrets.token_urlsafe(32)   # 256 bitow losowosci
    db.session.add(
        PasswordResetToken(user_id=user.id, token_hash=_digest(token), expires_at=now + TOKEN_LIFETIME)
    )
    db.session.commit()
    return token


def find_valid_token(token: str) -> PasswordResetToken | None:
    record = db.session.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == _digest(token))
    )
    if record is None or record.used_at is not None or as_utc(record.expires_at) <= utcnow():
        return None
    return record
