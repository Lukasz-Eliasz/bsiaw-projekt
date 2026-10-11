from urllib.parse import urlsplit

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .extensions import db
from .forms import LoginForm, RegisterForm
from .models import User
from .security import hash_password, needs_rehash, verify_password

bp = Blueprint("auth", __name__)


def _safe_next(target: str | None) -> str | None:
    """Przyjmuje tylko sciezki w obrebie naszej strony (ochrona przed open redirect)."""
    if not target:
        return None
    target = target.replace("\\", "/")
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    return target


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User(email=email, password_hash=hash_password(form.password.data))
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            # Unikalnosc adresu pilnuje baza, wiec dwa rownoczesne zadania
            # nie utworza dwoch kont.
            db.session.rollback()
            form.email.errors.append("Konto z tym adresem e-mail już istnieje.")
        else:
            flash("Konto zostało utworzone. Możesz się zalogować.", "success")
            return redirect(url_for("auth.login"))

    return render_template("register.html", form=form), 400 if form.errors else 200


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = db.session.scalar(select(User).where(User.email == email))

        if verify_password(user.password_hash if user else None, form.password.data):
            if needs_rehash(user.password_hash):
                user.password_hash = hash_password(form.password.data)
                db.session.commit()

            # Nowa sesja po zalogowaniu (ochrona przed session fixation).
            session.clear()
            session.permanent = True
            login_user(user)
            return redirect(_safe_next(request.args.get("next")) or url_for("main.dashboard"))

        # Ten sam komunikat dla zlego hasla i nieistniejacego konta.
        flash("Nieprawidłowy adres e-mail lub hasło.", "error")
        return render_template("login.html", form=form), 401

    return render_template("login.html", form=form), 400 if form.errors else 200


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("Wylogowano.", "success")
    return redirect(url_for("main.index"))
