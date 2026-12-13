from flask import Blueprint, abort, flash, make_response, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy.exc import IntegrityError

from . import audit, mail, two_factor
from .extensions import db
from .forms import (
    ChangePasswordForm,
    ChangePasswordTwoFactorForm,
    DisableTwoFactorForm,
    RecoveryCodesForm,
    TotpSetupForm,
    UsernameForm,
)
from .security import hash_password, verify_password
from .usernames import TAKEN_MESSAGE, username_taken

bp = Blueprint("account", __name__, url_prefix="/account")

LOCKED_MESSAGE = "Zbyt wiele błędnych kodów. Spróbuj ponownie za 15 minut."
# Po tylu blednych obecnych haslach z rzedu wylogowujemy: ktos z przejeta sesja
# nie zgadnie hasla metoda prob (dodatkowo limit zadan w WAF).
PASSWORD_CHANGE_MAX_FAILURES = 5


def _no_store(response):
    # Strony z sekretem TOTP i kodami zapasowymi nie moga trafic do cache przegladarki ani proxy.
    response.headers["Cache-Control"] = "no-store"
    return response


def _show_recovery_codes(codes: list[str], title: str):
    return _no_store(make_response(render_template("two_factor_recovery_codes.html", codes=codes, title=title)))


@bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def two_factor_setup():
    """Wlaczenie 2FA: skan kodu QR w aplikacji i potwierdzenie pierwszym kodem."""
    if current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    two_factor.start_setup(current_user)
    db.session.commit()

    form = TotpSetupForm()
    if form.validate_on_submit():
        codes = two_factor.confirm_setup(current_user, form.code.data)
        db.session.commit()
        if codes is not None:
            audit.security_event("two_factor_enabled", user_id=current_user.id)
            mail.send_security_notice(current_user.email, "Na Twoim koncie włączono weryfikację dwuetapową.")
            return _show_recovery_codes(codes, "Weryfikacja dwuetapowa jest włączona")
        form.code.errors.append("Nieprawidłowy kod. Sprawdź, czy zegar w telefonie jest ustawiony automatycznie.")

    response = make_response(
        render_template("two_factor_setup.html", form=form, secret=two_factor.plain_secret(current_user)),
        400 if form.errors else 200,
    )
    return _no_store(response)


@bp.get("/2fa/qr.svg")
@login_required
def two_factor_qr():
    # Obrazek z naszej domeny, a nie data: URI, wiec dziala z polityka CSP "default-src 'self'".
    if current_user.two_factor_enabled or current_user.totp_secret is None:
        abort(404)
    response = make_response(two_factor.qr_svg(current_user))
    response.mimetype = "image/svg+xml"
    return _no_store(response)


@bp.route("/2fa/disable", methods=["GET", "POST"])
@login_required
def two_factor_disable():
    if not current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    form = DisableTwoFactorForm()
    if form.validate_on_submit():
        if two_factor.is_locked(current_user):
            flash(LOCKED_MESSAGE, "error")
            return render_template("two_factor_disable.html", form=form), 429
        password_ok = verify_password(current_user.password_hash, form.password.data)
        # Kod sprawdzamy tylko przy poprawnym hasle, zeby nie zuzywac kodow zapasowych.
        code_ok = password_ok and two_factor.verify(current_user, form.code.data)
        if code_ok:
            two_factor.disable(current_user)
        db.session.commit()
        if not password_ok:
            audit.warning("two_factor_disable_bad_password", user_id=current_user.id)
        if code_ok:
            audit.security_event("two_factor_disabled", user_id=current_user.id)
            mail.send_security_notice(current_user.email, "Na Twoim koncie wyłączono weryfikację dwuetapową.")
            flash("Weryfikacja dwuetapowa jest wyłączona.", "success")
            return redirect(url_for("main.dashboard"))
        flash("Nieprawidłowe hasło lub kod.", "error")
        return render_template("two_factor_disable.html", form=form), 401

    return render_template("two_factor_disable.html", form=form), 400 if form.errors else 200


@bp.route("/2fa/recovery-codes", methods=["GET", "POST"])
@login_required
def recovery_codes():
    """Nowe kody zapasowe, np. gdy stare sie skonczyly. Stare przestaja dzialac."""
    if not current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    form = RecoveryCodesForm()
    if form.validate_on_submit():
        if two_factor.is_locked(current_user):
            flash(LOCKED_MESSAGE, "error")
            return render_template("two_factor_new_codes.html", form=form), 429
        ok = two_factor.verify(current_user, form.code.data)
        codes = two_factor.regenerate_recovery_codes(current_user) if ok else None
        db.session.commit()
        if codes is not None:
            audit.security_event("recovery_codes_regenerated", user_id=current_user.id)
            return _show_recovery_codes(codes, "Nowe kody zapasowe")
        flash("Nieprawidłowy kod.", "error")
        return render_template("two_factor_new_codes.html", form=form), 401

    return render_template("two_factor_new_codes.html", form=form), 400 if form.errors else 200


@bp.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    """Zmiana hasla: obecne haslo (+ kod 2FA, gdy wlaczone), nowe haslo zgodne z polityka.

    Po zmianie wszystkie inne sesje (inne urzadzenia) przestaja dzialac, biezaca zostaje.
    """
    user = current_user._get_current_object()
    needs_code = user.two_factor_enabled
    form = ChangePasswordTwoFactorForm() if needs_code else ChangePasswordForm()
    form.policy_email, form.policy_username = user.email, user.username

    def render(status: int):
        return _no_store(make_response(render_template("account_password.html", form=form, needs_code=needs_code), status))

    if not form.validate_on_submit():
        return render(400 if form.errors else 200)

    if needs_code and two_factor.is_locked(user):
        flash(LOCKED_MESSAGE, "error")
        return render(429)

    if not verify_password(user.password_hash, form.current_password.data):
        failures = session.get("password_change_failures", 0) + 1
        session["password_change_failures"] = failures
        audit.warning("password_change_bad_password", user_id=user.id, failures=failures)
        if failures >= PASSWORD_CHANGE_MAX_FAILURES:
            audit.warning("password_change_locked_out", user_id=user.id)
            logout_user()
            session.clear()
            flash("Zbyt wiele błędnych prób podania hasła. Zaloguj się ponownie.", "error")
            return redirect(url_for("auth.login"))
        form.current_password.errors.append("Nieprawidłowe obecne hasło.")
        return render(401)

    # Kod 2FA sprawdzamy dopiero po poprawnym hasle, zeby nie zuzywac kodow zapasowych.
    if needs_code and not two_factor.verify(user, form.code.data):
        db.session.commit()  # licznik blednych kodow
        form.code.errors.append("Nieprawidłowy kod.")
        return render(401)

    if verify_password(user.password_hash, form.password.data):
        form.password.errors.append("Nowe hasło musi być inne niż obecne.")
        return render(400)

    user.password_hash = hash_password(form.password.data)
    # Inne urzadzenia: stare ciasteczka sesji przestaja dzialac (nowa wersja sesji).
    user.session_version += 1
    db.session.commit()
    # Biezaca sesja: nowa (ochrona przed session fixation) z nowa wersja.
    session.clear()
    session.permanent = True
    login_user(user)
    audit.security_event("password_changed", user_id=user.id, two_factor=needs_code)
    mail.send_security_notice(user.email, "Hasło do Twojego konta zostało zmienione.")
    flash("Hasło zostało zmienione. Inne urządzenia zostały wylogowane.", "success")
    return redirect(url_for("main.dashboard"))


@bp.route("/username", methods=["GET", "POST"])
@login_required
def change_username():
    form = UsernameForm()
    if request.method == "GET":
        form.username.data = current_user.username

    if form.validate_on_submit():
        new_name = form.username.data
        if new_name == current_user.username:
            return redirect(url_for("main.dashboard"))
        if username_taken(new_name, exclude_user_id=current_user.id):
            form.username.errors.append(TAKEN_MESSAGE)
        else:
            current_user.username = new_name
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                form.username.errors.append(TAKEN_MESSAGE)
            else:
                flash("Nazwa użytkownika została zmieniona.", "success")
                return redirect(url_for("main.dashboard"))

    return render_template("account_username.html", form=form), 400 if form.errors else 200
