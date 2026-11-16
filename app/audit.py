"""Dziennik zdarzen bezpieczenstwa: nieudane logowania, blokady 2FA, reset hasla itd.

Kazde zdarzenie to jedna linia "SECURITY {json}" w logach aplikacji. W Azure trafia do
Log Analytics (tabela AppServiceConsoleLogs) i do Application Insights (tabela traces,
pola zdarzenia w customDimensions), gdzie mozna je filtrowac i ustawic na nich alerty.

W logach nie zapisujemy hasel, kodow, tokenow ani adresow e-mail.
"""
import json
import logging

from flask import has_request_context, request

logger = logging.getLogger("app.security")


def _client_ip() -> str | None:
    return request.remote_addr if has_request_context() else None


def security_event(event: str, *, level: int = logging.INFO, user_id: int | None = None, **fields) -> None:
    data = {"event": event, "ip": _client_ip(), "user_id": user_id, **fields}
    if has_request_context():
        data["path"] = request.path
        data["user_agent"] = (request.user_agent.string or "")[:200]
    data = {key: value for key, value in data.items() if value is not None}
    # extra: osobne pola w Application Insights (customDimensions), latwe do filtrowania.
    logger.log(
        level,
        "SECURITY %s",
        json.dumps(data, ensure_ascii=False),
        extra={f"security_{key}": value for key, value in data.items()},
    )


def warning(event: str, **kwargs) -> None:
    security_event(event, level=logging.WARNING, **kwargs)
