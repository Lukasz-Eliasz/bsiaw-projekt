"""Panel administratora: role uzytkownikow (RBAC) i blokowanie kont.

Kazdy widok ma @role_required(ROLE_ADMIN, two_factor=True): wymagana rola administratora
i wlaczona weryfikacja dwuetapowa. Test tests/test_admin.py sprawdza, ze zaden adres
/admin nie jest dostepny bez tej ochrony. Kazda zmiana trafia do dziennika zdarzen.
"""
from flask import Blueprint, abort, flash, redirect, render_template, url_for
from flask_login import current_user
from sqlalchemy import select

from . import audit
from .extensions import db
from .forms import ROLE_LABELS, BlockForm, RoleForm
from .models import ROLE_ADMIN, User
from .permissions import role_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _target_user(user_id: int) -> User:
    user = db.session.get(User, user_id)
    if user is None:
        abort(404)
    return user


def _refuse_self(user: User, action: str) -> bool:
    """Administrator nie zmienia wlasnej roli ani nie blokuje siebie (nie odetnie sobie dostepu)."""
    if user.id != current_user.id:
        return False
    audit.warning("admin_self_change_refused", user_id=current_user.id, action=action)
    flash("Nie możesz zmienić roli ani zablokować własnego konta.", "error")
    return True


@bp.get("/")
@role_required(ROLE_ADMIN, two_factor=True)
def users():
    all_users = db.session.scalars(select(User).order_by(User.id)).all()
    role_forms = {user.id: RoleForm(formdata=None, role=user.role, prefix=f"u{user.id}") for user in all_users}
    return render_template(
        "admin_users.html",
        users=all_users,
        role_forms=role_forms,
        block_form=BlockForm(formdata=None),
        role_labels=ROLE_LABELS,
    )


@bp.post("/users/<int:user_id>/role")
@role_required(ROLE_ADMIN, two_factor=True)
def change_role(user_id: int):
    user = _target_user(user_id)
    form = RoleForm(prefix=f"u{user.id}")
    if not form.validate_on_submit():
        abort(400)
    if _refuse_self(user, "change_role"):
        return redirect(url_for("admin.users"))

    old_role, new_role = user.role, form.role.data
    if old_role != new_role:
        user.role = new_role
        db.session.commit()
        audit.warning(
            "role_changed", user_id=current_user.id, target_user_id=user.id, old_role=old_role, new_role=new_role
        )
    flash(f"{user.username}: rola {ROLE_LABELS[new_role].lower()}.", "success")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/block")
@role_required(ROLE_ADMIN, two_factor=True)
def toggle_block(user_id: int):
    user = _target_user(user_id)
    if not BlockForm().validate_on_submit():
        abort(400)
    if _refuse_self(user, "toggle_block"):
        return redirect(url_for("admin.users"))

    user.is_blocked = not user.is_blocked
    if user.is_blocked:
        # Wszystkie sesje zablokowanego konta przestaja dzialac od razu.
        user.session_version += 1
    db.session.commit()
    audit.warning(
        "account_blocked" if user.is_blocked else "account_unblocked",
        user_id=current_user.id,
        target_user_id=user.id,
    )
    flash(f"{user.username}: konto {'zablokowane' if user.is_blocked else 'odblokowane'}.", "success")
    return redirect(url_for("admin.users"))
