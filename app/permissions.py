"""Kontrola dostepu oparta na rolach (RBAC).

Role (app/models.py, ROLES) tworza hierarchie: user < moderator < admin.

- user:      tworzy przepisy i komentarze, edytuje i usuwa tylko wlasne,
- moderator: dodatkowo usuwa cudze przepisy i komentarze (moderacja tresci);
             cudzych tresci nie edytuje, zeby nikt nie mogl pisac w imieniu autora,
- admin:     dodatkowo panel /admin: role uzytkownikow i blokowanie kont.

Kazda odmowa dostepu i kazda akcja moderatora lub administratora trafia do dziennika
zdarzen bezpieczenstwa (app/audit.py).
"""
from functools import wraps

from flask import abort
from flask_login import current_user

from . import audit
from .models import ROLE_MODERATOR, User


def deny(reason: str, **fields):
    """Odmowa dostepu: wpis w dzienniku i odpowiedz 403."""
    audit.warning(
        "access_denied",
        user_id=current_user.id if current_user.is_authenticated else None,
        role=current_user.role if current_user.is_authenticated else None,
        reason=reason,
        **fields,
    )
    abort(403)


def role_required(role: str, *, two_factor: bool = False):
    """Dekorator widoku: wymaga zalogowania i co najmniej podanej roli.

    Niezalogowany tez dostaje 403, a nie przekierowanie na logowanie, zeby nie zdradzac,
    ktore adresy sa panelem administracyjnym.

    two_factor=True: dodatkowo konto musi miec wlaczona weryfikacje dwuetapowa. Konto
    z szerokimi uprawnieniami nie moze byc chronione samym haslem.
    """

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated or not current_user.has_role(role):
                deny("role_required", required_role=role)
            if two_factor and not current_user.two_factor_enabled:
                deny("two_factor_required", required_role=role)
            return view(*args, **kwargs)

        wrapper.required_role = role  # dla testu, ktory sprawdza ochrone wszystkich widokow
        return wrapper

    return decorator


def can_edit(user: User, content) -> bool:
    """Edytowac przepis lub komentarz moze tylko jego autor."""
    return user.is_authenticated and content.user_id == user.id


def can_delete(user: User, content) -> bool:
    """Usunac moze autor albo moderator (i administrator)."""
    return user.is_authenticated and (content.user_id == user.id or user.has_role(ROLE_MODERATOR))
