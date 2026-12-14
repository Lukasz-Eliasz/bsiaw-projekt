from datetime import datetime, timezone

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import func, select

from . import audit
from .permissions import can_delete, can_edit, deny
from .extensions import db
from .forms import RECIPE_CATEGORIES, CommentForm, DeleteActionForm, RecipeForm
from .models import Recipe, RecipeComment

bp = Blueprint("forum", __name__, url_prefix="/forum")

VALID_CATEGORY_NAMES = {name for name, _ in RECIPE_CATEGORIES}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _log_moderation(event: str, content, **fields) -> None:
    """Usuniecie cudzej tresci przez moderatora zawsze zostawia slad w dzienniku."""
    if content.user_id != current_user.id:
        audit.warning(event, user_id=current_user.id, role=current_user.role, author_id=content.user_id, **fields)


def is_rate_limited(user_id: int) -> bool:
    """Sprawdza w bazie, czy uzytkownik przekroczyl limit publikacji w oknie czasowym."""
    max_posts = current_app.config.get("FORUM_RATE_LIMIT_MAX", 5)
    window_seconds = current_app.config.get("FORUM_RATE_LIMIT_WINDOW", 60)
    now = _now_utc()

    recent_recipes = (
        db.session.execute(
            select(Recipe.created_at)
            .where(Recipe.user_id == user_id)
            .order_by(Recipe.id.desc())
            .limit(max_posts)
        )
        .scalars()
        .all()
    )
    recent_comments = (
        db.session.execute(
            select(RecipeComment.created_at)
            .where(RecipeComment.user_id == user_id)
            .order_by(RecipeComment.id.desc())
            .limit(max_posts)
        )
        .scalars()
        .all()
    )

    timestamps = [_ensure_utc(ts) for ts in (*recent_recipes, *recent_comments) if ts is not None]
    recent_count = sum(1 for ts in timestamps if (now - ts).total_seconds() < window_seconds)
    if recent_count >= max_posts:
        audit.warning("forum_rate_limited", user_id=user_id, limit=max_posts, window_seconds=window_seconds)
        return True
    return False


@bp.route("/", methods=["GET", "POST"])
@login_required
def recipe_list():
    form = RecipeForm()
    selected_category = request.args.get("category", "").strip()

    if form.validate_on_submit():
        if is_rate_limited(current_user.id):
            flash(
                "Zbyt wiele wpisów w krótkim czasie. Odczekaj chwilę przed dodaniem kolejnego przepisu.",
                "error",
            )
            return _render_list(form, selected_category, 429)

        recipe = Recipe(
            user_id=current_user.id,
            category=form.category.data,
            title=form.title.data,
            content=form.content.data,
            created_at=_now_utc(),
        )
        db.session.add(recipe)
        db.session.commit()
        flash("Przepis został opublikowany.", "success")
        return redirect(url_for("forum.recipe_detail", recipe_id=recipe.id))

    status_code = 400 if request.method == "POST" else 200
    return _render_list(form, selected_category, status_code)


def _render_list(form: RecipeForm, selected_category: str, status_code: int):
    recipes = _fetch_recipes(selected_category)
    return (
        render_template(
            "forum_list.html",
            recipes=recipes,
            comment_counts=_comment_counts([recipe.id for recipe in recipes]),
            form=form,
            categories=RECIPE_CATEGORIES,
            selected_category=selected_category,
        ),
        status_code,
    )


def _comment_counts(recipe_ids: list[int]) -> dict[int, int]:
    """Liczba komentarzy pod kazdym przepisem z listy, jednym zapytaniem GROUP BY."""
    if not recipe_ids:
        return {}
    rows = db.session.execute(
        select(RecipeComment.recipe_id, func.count())
        .where(RecipeComment.recipe_id.in_(recipe_ids))
        .group_by(RecipeComment.recipe_id)
    ).all()
    return {recipe_id: count for recipe_id, count in rows}


def _fetch_recipes(selected_category: str) -> list[Recipe]:
    stmt = select(Recipe).order_by(Recipe.created_at.desc(), Recipe.id.desc())
    if selected_category in VALID_CATEGORY_NAMES:
        stmt = stmt.where(Recipe.category == selected_category)
    return list(db.session.execute(stmt).scalars().all())


@bp.route("/<int:recipe_id>", methods=["GET", "POST"])
@login_required
def recipe_detail(recipe_id: int):
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)

    form = CommentForm()
    delete_form = DeleteActionForm()

    if form.validate_on_submit():
        if is_rate_limited(current_user.id):
            flash(
                "Zbyt wiele komentarzy w krótkim czasie. Odczekaj chwilę przed wysłaniem kolejnego.",
                "error",
            )
            comments = fetch_comments(recipe.id)
            return (
                render_template(
                    "forum_detail.html",
                    recipe=recipe,
                    comments=comments,
                    form=form,
                    delete_form=delete_form,
                ),
                429,
            )

        try:
            create_comment(recipe, form.content.data, int(form.parent_id.data) if form.parent_id.data else None)
        except InvalidParent:
            abort(400)
        flash("Komentarz został dodany.", "success")
        return redirect(url_for("forum.recipe_detail", recipe_id=recipe.id))

    comments = fetch_comments(recipe.id)
    status_code = 400 if request.method == "POST" else 200
    return (
        render_template(
            "forum_detail.html",
            recipe=recipe,
            comments=comments,
            form=form,
            delete_form=delete_form,
        ),
        status_code,
    )


class InvalidParent(ValueError):
    """Komentarz nadrzedny nie istnieje, jest pod innym przepisem albo sam jest odpowiedzia."""


def create_comment(recipe: Recipe, content: str, parent_id: int | None) -> RecipeComment:
    """Dodaje komentarz zalogowanego uzytkownika. Wspolne dla formularza i API (app/api.py).

    Tresc musi byc juz zwalidowana i oczyszczona (sanitize_text).
    """
    if parent_id is not None:
        parent_comment = db.session.get(RecipeComment, parent_id)
        # Blokujemy podpinanie komentarzy pod inny przepis oraz wielopoziomowe zagniezdzenia
        if (
            parent_comment is None
            or parent_comment.recipe_id != recipe.id
            or parent_comment.parent_id is not None
        ):
            raise InvalidParent()

    comment = RecipeComment(
        recipe_id=recipe.id,
        user_id=current_user.id,
        parent_id=parent_id,
        content=content,
        created_at=_now_utc(),
    )
    db.session.add(comment)
    db.session.commit()
    return comment


def fetch_comments(recipe_id: int) -> list[RecipeComment]:
    stmt = (
        select(RecipeComment)
        .where(RecipeComment.recipe_id == recipe_id)
        .order_by(RecipeComment.created_at.asc(), RecipeComment.id.asc())
    )
    return list(db.session.execute(stmt).scalars().all())


@bp.route("/<int:recipe_id>/edit", methods=["GET", "POST"])
@login_required
def edit_recipe(recipe_id: int):
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)
    if not can_edit(current_user, recipe):
        deny("not_author", recipe_id=recipe.id)

    form = RecipeForm(obj=recipe)
    if form.validate_on_submit():
        recipe.category = form.category.data
        recipe.title = form.title.data
        recipe.content = form.content.data
        recipe.updated_at = _now_utc()
        db.session.commit()
        flash("Przepis został zaktualizowany.", "success")
        return redirect(url_for("forum.recipe_detail", recipe_id=recipe.id))

    status_code = 400 if request.method == "POST" else 200
    return render_template("forum_edit_recipe.html", form=form, recipe=recipe), status_code


@bp.route("/<int:recipe_id>/delete", methods=["GET", "POST"])
@login_required
def delete_recipe(recipe_id: int):
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)
    if not can_delete(current_user, recipe):
        deny("not_author_or_moderator", recipe_id=recipe.id)

    form = DeleteActionForm()
    if request.method == "GET":
        # GET tylko pokazuje strone potwierdzenia; usuniecie wymaga POST z tokenem CSRF.
        comment_total = db.session.scalar(
            select(func.count()).select_from(RecipeComment).where(RecipeComment.recipe_id == recipe.id)
        )
        return render_template(
            "forum_confirm_delete.html",
            form=form,
            kind="recipe",
            recipe=recipe,
            related_count=comment_total,
            action_url=url_for("forum.delete_recipe", recipe_id=recipe.id),
            cancel_url=url_for("forum.recipe_detail", recipe_id=recipe.id),
        )
    if not form.validate_on_submit():
        abort(400)

    _log_moderation("recipe_deleted_by_moderator", recipe, recipe_id=recipe.id)
    db.session.delete(recipe)
    db.session.commit()
    flash("Przepis został usunięty.", "info")
    return redirect(url_for("forum.recipe_list"))


@bp.route("/comments/<int:comment_id>/edit", methods=["GET", "POST"])
@login_required
def edit_comment(comment_id: int):
    comment = db.session.get(RecipeComment, comment_id)
    if comment is None:
        abort(404)
    if not can_edit(current_user, comment):
        deny("not_author", comment_id=comment.id)

    form = CommentForm(obj=comment)
    if form.validate_on_submit():
        comment.content = form.content.data
        comment.updated_at = _now_utc()
        db.session.commit()
        flash("Komentarz został zaktualizowany.", "success")
        return redirect(url_for("forum.recipe_detail", recipe_id=comment.recipe_id))

    status_code = 400 if request.method == "POST" else 200
    return render_template("forum_edit_comment.html", form=form, comment=comment), status_code


@bp.route("/comments/<int:comment_id>/delete", methods=["GET", "POST"])
@login_required
def delete_comment(comment_id: int):
    comment = db.session.get(RecipeComment, comment_id)
    if comment is None:
        abort(404)
    if not can_delete(current_user, comment):
        deny("not_author_or_moderator", comment_id=comment.id)

    form = DeleteActionForm()
    if request.method == "GET":
        reply_total = db.session.scalar(
            select(func.count()).select_from(RecipeComment).where(RecipeComment.parent_id == comment.id)
        )
        return render_template(
            "forum_confirm_delete.html",
            form=form,
            kind="reply" if comment.parent_id else "comment",
            comment=comment,
            related_count=reply_total,
            action_url=url_for("forum.delete_comment", comment_id=comment.id),
            cancel_url=url_for("forum.recipe_detail", recipe_id=comment.recipe_id),
        )
    if not form.validate_on_submit():
        abort(400)

    recipe_id = comment.recipe_id
    _log_moderation("comment_deleted_by_moderator", comment, comment_id=comment.id, recipe_id=recipe_id)
    db.session.delete(comment)
    db.session.commit()
    flash("Komentarz został usunięty.", "info")
    return redirect(url_for("forum.recipe_detail", recipe_id=recipe_id))