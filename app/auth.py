import time
from urllib.parse import urlsplit

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from . import audit, mail, password_reset, two_factor
from .extensions import db
from .forms import (
    ForgotPasswordForm,
    LoginForm,
    RegisterForm,
    ResetPasswordForm,
    ResetPasswordTwoFactorForm,
    TwoFactorForm,
)
from .models import User
from .security import hash_password, needs_rehash, verify_password
from .timeutil import utcnow
from .usernames import TAKEN_MESSAGE, username_taken

bp = Blueprint("auth", __name__)

# Ile czasu uzytkownik ma na drugi krok logowania po podaniu poprawnego hasla.
TWO_FACTOR_WINDOW_SECONDS = 300
LOCKED_MESSAGE = "Zbyt wiele błędnych kodów. Spróbuj ponownie za 15 minut."


def _safe_next(target: str | None) -> str | None:
    """Przyjmuje tylko sciezki w obrebie naszej strony (ochrona przed open redirect)."""
    if not target:
        return None
    target = target.replace("\\", "/")
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    return target


def _start_session(user: User, next_url: str | None):
    # Nowa sesja po zalogowaniu (ochrona przed session fixation).
    session.clear()
    session.permanent = True
    login_user(user)
    return redirect(next_url or url_for("forum.recipe_list"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("forum.recipe_list"))

    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        username = form.username.data
        if username_taken(username):
            form.username.errors.append(TAKEN_MESSAGE)
        else:
            user = User(email=email, username=username, password_hash=hash_password(form.password.data))
            db.session.add(user)
            try:
                db.session.commit()
            except IntegrityError:
                # Unikalnosci adresu i nazwy pilnuje baza, wiec dwa rownoczesne
                # zadania nie utworza dwoch kont.
                db.session.rollback()
                if username_taken(username):
                    form.username.errors.append(TAKEN_MESSAGE)
                else:
                    form.email.errors.append("Konto z tym adresem e-mail już istnieje.")
            else:
                audit.security_event("registration", user_id=user.id)
                flash("Konto zostało utworzone. Możesz się zalogować.", "success")
                return redirect(url_for("auth.login"))

    return render_template("register.html", form=form), 400 if form.errors else 200


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("forum.recipe_list"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = db.session.scalar(select(User).where(User.email == email))

        if verify_password(user.password_hash if user else None, form.password.data):
            if user.is_blocked:
                # Komunikat dopiero po poprawnym hasle, wiec nie zdradza, ze konto istnieje.
                audit.warning("login_blocked_account", user_id=user.id)
                flash("To konto zostało zablokowane przez administratora.", "error")
                return render_template("login.html", form=form), 403
            if needs_rehash(user.password_hash):
                # Np. konto sprzed wprowadzenia pieprzu: haslo znamy tylko teraz, przy logowaniu.
                user.password_hash = hash_password(form.password.data)
                db.session.commit()
                audit.security_event("password_hash_upgraded", user_id=user.id)

            next_url = _safe_next(request.args.get("next"))
            if user.two_factor_enabled:
                # Haslo jest poprawne, ale sesja zalogowanego uzytkownika powstanie
                # dopiero po podaniu kodu z aplikacji.
                audit.security_event("login_password_ok_2fa_required", user_id=user.id)
                session.clear()
                session["2fa_user"] = user.get_id()
                session["2fa_deadline"] = time.time() + TWO_FACTOR_WINDOW_SECONDS
                session["2fa_next"] = next_url
                return redirect(url_for("auth.login_two_factor"))
            audit.security_event("login_success", user_id=user.id, two_factor=False)
            return _start_session(user, next_url)

        # W logu odrozniamy zle haslo od nieistniejacego konta (uzytkownik tego nie widzi).
        audit.warning(
            "login_failed",
            user_id=user.id if user else None,
            reason="bad_password" if user else "unknown_account",
        )
        # Ten sam komunikat dla zlego hasla i nieistniejacego konta.
        flash("Nieprawidłowy adres e-mail lub hasło.", "error")
        return render_template("login.html", form=form), 401

    return render_template("login.html", form=form), 400 if form.errors else 200


def _pending_two_factor_user() -> User | None:
    """Uzytkownik, ktory podal poprawne haslo i czeka na drugi krok logowania."""
    pending = session.get("2fa_user")
    if not pending or time.time() > session.get("2fa_deadline", 0):
        return None
    user_id, version = (int(part) for part in pending.split(":"))
    user = db.session.get(User, user_id)
    if user is None or user.session_version != version or not user.two_factor_enabled or user.is_blocked:
        return None
    return user


def _restart_login(message: str, category: str = "info"):
    session.clear()
    flash(message, category)
    return redirect(url_for("auth.login"))


@bp.route("/login/2fa", methods=["GET", "POST"])
def login_two_factor():
    user = _pending_two_factor_user()
    if user is None:
        return _restart_login("Zaloguj się ponownie.")

    form = TwoFactorForm()
    if form.validate_on_submit():
        if two_factor.is_locked(user):
            return _restart_login(LOCKED_MESSAGE, "error")
        ok = two_factor.verify(user, form.code.data)
        db.session.commit()   # zapis numeru uzytego kodu albo licznika bledow
        if ok:
            audit.security_event("login_success", user_id=user.id, two_factor=True, method=ok)
            return _start_session(user, session.get("2fa_next"))
        if two_factor.is_locked(user):
            return _restart_login(LOCKED_MESSAGE, "error")
        form.code.errors.append("Nieprawidłowy kod.")
        return render_template("login_2fa.html", form=form), 401

    return render_template("login_2fa.html", form=form), 400 if form.errors else 200


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    audit.security_event("logout", user_id=current_user.id)
    logout_user()
    session.clear()
    flash("Wylogowano.", "success")
    return redirect(url_for("main.index"))


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    form = ForgotPasswordForm()
    if form.validate_on_submit():
        email = form.email.data.lower()
        user = db.session.scalar(select(User).where(User.email == email))
        audit.security_event("password_reset_requested", user_id=user.id if user else None, account_exists=user is not None)
        if user is not None:
            token = password_reset.create_token(user)
            link = current_app.config["APP_BASE_URL"] + url_for("auth.reset_password", token=token)
            mail.send_password_reset(user.email, link)
        # Ta sama odpowiedz niezaleznie od tego, czy konto istnieje.
        flash(
            "Jeśli konto z tym adresem istnieje, wysłaliśmy na nie link do zmiany hasła. "
            "Link jest ważny 15 minut.",
            "info",
        )
        return redirect(url_for("auth.login"))

    return render_template("forgot_password.html", form=form), 400 if form.errors else 200


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    record = password_reset.find_valid_token(token)
    if record is None:
        audit.warning("password_reset_invalid_token")
        flash("Link do zmiany hasła jest nieprawidłowy, został już użyty albo wygasł.", "error")
        return redirect(url_for("auth.forgot_password"))

    user = db.session.get(User, record.user_id)
    # Przy wlaczonym 2FA sam link z e-maila nie wystarcza: przejecie skrzynki
    # nie moze dawac przejecia konta.
    needs_code = user.two_factor_enabled
    form = ResetPasswordTwoFactorForm() if needs_code else ResetPasswordForm()
    form.policy_email, form.policy_username = user.email, user.username
    if form.validate_on_submit():
        if needs_code:
            if two_factor.is_locked(user):
                flash(LOCKED_MESSAGE, "error")
                return render_template("reset_password.html", form=form, needs_code=True), 429
            ok = two_factor.verify(user, form.code.data)
            if not ok:
                db.session.commit()   # licznik bledow; token pozostaje wazny
                form.code.errors.append("Nieprawidłowy kod.")
                return render_template("reset_password.html", form=form, needs_code=True), 401
        user.password_hash = hash_password(form.password.data)
        # Wylogowanie ze wszystkich urzadzen: stare ciasteczka sesji przestaja dzialac.
        user.session_version += 1
        record.used_at = utcnow()
        db.session.commit()
        session.clear()
        audit.security_event("password_reset_completed", user_id=user.id, two_factor=needs_code)
        mail.send_security_notice(user.email, "Hasło do Twojego konta zostało zmienione.")
        flash("Hasło zostało zmienione. Zaloguj się nowym hasłem.", "success")
        return redirect(url_for("auth.login"))

    return render_template("reset_password.html", form=form, needs_code=needs_code), 400 if form.errors else 200
