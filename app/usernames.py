"""Sprawdzanie zajetosci nazwy uzytkownika (bez rozrozniania wielkosci liter)."""

from sqlalchemy import func, select

from .extensions import db
from .models import User

TAKEN_MESSAGE = "Ta nazwa jest już zajęta. Wybierz inną."


def username_taken(username: str, exclude_user_id: int | None = None) -> bool:
    stmt = select(User.id).where(func.lower(User.username) == username.lower())
    if exclude_user_id is not None:
        stmt = stmt.where(User.id != exclude_user_id)
    return db.session.execute(stmt.limit(1)).first() is not None
