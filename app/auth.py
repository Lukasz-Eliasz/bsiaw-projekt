import time
from urllib.parse import urlsplit

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from . import email_code, mail, password_reset
from .extensions import db
from .forms import ForgotPasswordForm, LoginForm, RegisterForm, ResetPasswordForm, SendCodeForm, TwoFactorForm
from .models import User
from .security import hash_password, needs_rehash, verify_password
from .timeutil import utcnow
from .usernames import TAKEN_MESSAGE, username_taken

bp = Blueprint("auth", __name__)

# Ile czasu uzytkownik ma na drugi krok logowania po podaniu poprawnego hasla.
TWO_FACTOR_WINDOW_SECONDS = 600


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
            if needs_rehash(user.password_hash):
                user.password_hash = hash_password(form.password.data)
                db.session.commit()

            next_url = _safe_next(request.args.get("next"))
            if user.two_factor_enabled:
                # Haslo jest poprawne, ale sesja zalogowanego uzytkownika powstanie
                # dopiero po podaniu kodu z e-maila.
                if not email_code.is_active(user) or email_code.can_send(user):
                    sent = email_code.issue(user)
                    db.session.commit()
                    if not sent:
                        flash("Nie udało się wysłać kodu. Spróbuj wysłać go ponownie.", "error")
                session.clear()
                session["2fa_user"] = user.get_id()
                session["2fa_deadline"] = time.time() + TWO_FACTOR_WINDOW_SECONDS
                session["2fa_next"] = next_url
                return redirect(url_for("auth.login_two_factor"))
            return _start_session(user, next_url)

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
    if user is None or user.session_version != version or not user.two_factor_enabled:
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
        if not email_code.is_active(user):
            form.code.errors.append("Kod wygasł albo został unieważniony. Wyślij nowy kod.")
            return render_template("login_2fa.html", form=form, resend_form=SendCodeForm(), email=user.email), 401

        ok = email_code.verify(user, form.code.data)
        db.session.commit()   # zapis licznika bledow albo usuniecie zuzytego kodu
        if ok:
            return _start_session(user, session.get("2fa_next"))
        if not email_code.is_active(user):
            return _restart_login("Zbyt wiele błędnych kodów. Zaloguj się ponownie.", "error")
        form.code.errors.append("Nieprawidłowy kod.")
        return render_template("login_2fa.html", form=form, resend_form=SendCodeForm(), email=user.email), 401

    status = 400 if form.errors else 200
    return render_template("login_2fa.html", form=form, resend_form=SendCodeForm(), email=user.email), status


@bp.route("/login/2fa/resend", methods=["POST"])
def login_two_factor_resend():
    user = _pending_two_factor_user()
    if user is None:
        return _restart_login("Zaloguj się ponownie.")

    if SendCodeForm().validate_on_submit():
        if not email_code.can_send(user):
            flash("Nowy kod możesz wysłać za minutę.", "error")
        elif email_code.issue(user):
            flash("Wysłaliśmy nowy kod.", "success")
        else:
            flash("Nie udało się wysłać kodu. Spróbuj ponownie za chwilę.", "error")
        db.session.commit()
    return redirect(url_for("auth.login_two_factor"))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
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
        flash("Link do zmiany hasła jest nieprawidłowy, został już użyty albo wygasł.", "error")
        return redirect(url_for("auth.forgot_password"))

    form = ResetPasswordForm()
    if form.validate_on_submit():
        user = db.session.get(User, record.user_id)
        user.password_hash = hash_password(form.password.data)
        # Wylogowanie ze wszystkich urzadzen: stare ciasteczka sesji przestaja dzialac.
        user.session_version += 1
        record.used_at = utcnow()
        db.session.commit()
        session.clear()
        flash("Hasło zostało zmienione. Zaloguj się nowym hasłem.", "success")
        return redirect(url_for("auth.login"))

    return render_template("reset_password.html", form=form), 400 if form.errors else 200
