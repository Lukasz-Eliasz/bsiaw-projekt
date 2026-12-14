// Dodawanie komentarzy i odpowiedzi bez przeladowania strony, przez API JSON (app/api.py).
//
// - plik z naszej domeny (CSP default-src 'self' blokuje skrypty wpisane w strone),
// - tresc z serwera wstawiamy wylacznie przez textContent, nigdy innerHTML (ochrona przed XSS),
// - zadanie: Content-Type application/json, token CSRF w naglowku X-CSRFToken,
//   ciasteczko sesji tylko dla tej samej strony (credentials: "same-origin"),
// - bez JavaScriptu formularze dzialaja jak dotad (zwykly POST z przeladowaniem strony).
(function () {
    "use strict";

    var forms = document.querySelectorAll("form[data-api-url]");
    if (!forms.length || !window.fetch) {
        return;
    }

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function setMessage(form, text, isError) {
        var box = form.querySelector(".api-message");
        if (!box) {
            box = el("p", "api-message");
            box.setAttribute("role", isError ? "alert" : "status");
            form.appendChild(box);
        }
        box.className = "api-message " + (isError ? "field-error" : "api-message-ok");
        box.textContent = text;
    }

    function errorText(status, data) {
        var error = (data && data.error) || {};
        if (error.fields) {
            var keys = Object.keys(error.fields);
            if (keys.length) return error.fields[keys[0]];
        }
        if (status === 401) return "Sesja wygasła. Zaloguj się ponownie.";
        return error.message || "Nie udało się dodać komentarza. Spróbuj ponownie.";
    }

    function commentElement(comment, isReply) {
        var label = isReply ? "odpowiedź" : "komentarz";
        var article = el("article", isReply ? "comment comment-reply" : "comment");

        var head = el("div", "comment-head");
        var avatar = el("span", "comment-avatar", comment.author.charAt(0).toUpperCase());
        avatar.setAttribute("aria-hidden", "true");
        var time = el("time", null, "przed chwilą");
        time.setAttribute("datetime", comment.created_at);
        var date = el("span", "comment-date");
        date.appendChild(time);
        head.appendChild(avatar);
        head.appendChild(el("span", "comment-author", comment.author));
        head.appendChild(date);
        article.appendChild(head);
        article.appendChild(el("p", "comment-text", comment.content));

        if (comment.edit_url || comment.delete_url) {
            var actions = el("div", "inline-actions");
            if (comment.edit_url) {
                var edit = el("a", null, "Edytuj " + label);
                edit.href = comment.edit_url;
                actions.appendChild(edit);
            }
            if (comment.delete_url) {
                var remove = el("a", "link-danger", "Usuń " + label);
                remove.href = comment.delete_url;
                actions.appendChild(remove);
            }
            article.appendChild(actions);
        }
        return article;
    }

    function insertComment(form, comment) {
        var section = form.closest(".comments");
        if (comment.parent_id) {
            var parent = form.closest("article.comment");
            var replies = parent.querySelector(".replies");
            if (!replies) {
                replies = el("div", "replies");
                parent.insertBefore(replies, parent.querySelector(".reply-box"));
            }
            replies.appendChild(commentElement(comment, true));
            var details = form.closest("details");
            if (details) details.open = false;
        } else {
            var empty = section.querySelector(".comments-empty");
            if (empty) empty.remove();
            section.insertBefore(commentElement(comment, false), section.querySelector(".comment-form"));
        }
        var count = section.querySelector(".section-count");
        if (count) count.textContent = String(parseInt(count.textContent, 10) + 1);
    }

    function submit(event) {
        var form = event.currentTarget;
        var textarea = form.querySelector('textarea[name="content"]');
        var parentInput = form.querySelector('input[name="parent_id"]');
        var tokenInput = form.querySelector('input[name="csrf_token"]');
        var button = form.querySelector('[type="submit"]');
        if (!textarea || !tokenInput) return;  // nietypowy formularz: zwykle wyslanie

        event.preventDefault();
        var payload = { content: textarea.value };
        if (parentInput && parentInput.value) payload.parent_id = parseInt(parentInput.value, 10);
        if (button) button.disabled = true;

        fetch(form.getAttribute("data-api-url"), {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-CSRFToken": tokenInput.value
            },
            body: JSON.stringify(payload)
        })
            .then(function (response) {
                return response.json().catch(function () { return {}; }).then(function (data) {
                    return { ok: response.ok, status: response.status, data: data };
                });
            })
            .then(function (result) {
                if (!result.ok || !result.data.comment) {
                    setMessage(form, errorText(result.status, result.data), true);
                    return;
                }
                textarea.value = "";
                insertComment(form, result.data.comment);
                setMessage(form, result.data.comment.parent_id ? "Odpowiedź została dodana." : "Komentarz został dodany.", false);
            })
            .catch(function () {
                setMessage(form, "Brak połączenia z serwerem. Spróbuj ponownie.", true);
            })
            .then(function () {
                if (button) button.disabled = false;
            });
    }

    Array.prototype.forEach.call(forms, function (form) {
        form.addEventListener("submit", submit);
    });
})();
