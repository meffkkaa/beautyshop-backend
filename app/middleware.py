from __future__ import annotations
import os
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

from app.db import get_conn
from app.errors import error_response
from app.security import hash_secret

_request_buckets: dict[str, deque[float]] = defaultdict(deque)


def reset_rate_limiter() -> None:
    _request_buckets.clear()


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path in ("/docs", "/redoc", "/openapi.json"):
            return await call_next(request)

        max_requests = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "120"))
        window_seconds = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))

        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = _request_buckets[client_ip]

        while bucket and now - bucket[0] >= window_seconds:
            bucket.popleft()

        if len(bucket) >= max_requests:
            return error_response(
                429,
                "TOO_MANY_REQUESTS",
                "Превышен лимит запросов, попробуйте позже",
            )

        bucket.append(now)
        return await call_next(request)


GUEST_ONLY_ROUTES = {
    ("POST", "/api/v1/auth/register"),
    ("POST", "/api/v1/auth/confirm-email"),
    ("POST", "/api/v1/auth/login"),
    ("POST", "/api/v1/auth/password-reset/request"),
    ("POST", "/api/v1/auth/password-reset"),
}

PUBLIC_OR_AUTH_ROUTES = [
    ("GET", re.compile(r"^/api/v1/products$")),
    ("GET", re.compile(r"^/api/v1/products/[0-9a-fA-F-]+$")),
    ("GET", re.compile(r"^/api/v1/categories$")),
    ("GET", re.compile(r"^/api/v1/brands$")),
]

ROLE_RULES: list[tuple[str, re.Pattern[str], set[str]]] = [
    ("POST", re.compile(r"^/api/v1/auth/logout$"), {"USER", "MANAGER", "ADMIN"}),
    ("GET", re.compile(r"^/api/v1/account$"), {"USER", "MANAGER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/products$"), {"ADMIN"}),
    ("PATCH", re.compile(r"^/api/v1/products/[0-9a-fA-F-]+$"), {"ADMIN"}),
    ("PATCH", re.compile(r"^/api/v1/products/[0-9a-fA-F-]+/status$"), {"ADMIN"}),
    ("GET", re.compile(r"^/api/v1/products/[0-9a-fA-F-]+/batches$"), {"MANAGER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/orders$"), {"USER"}),
    ("PATCH", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+$"), {"USER"}),
    ("GET", re.compile(r"^/api/v1/orders$"), {"USER", "ADMIN"}),
    ("GET", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+$"), {"USER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+/cancel$"), {"USER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+/confirm$"), {"ADMIN"}),
    ("POST", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+/issue$"), {"ADMIN"}),
    ("POST", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+/reallocate$"), {"ADMIN"}),
    ("POST", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+/return$"), {"ADMIN"}),
    ("GET", re.compile(r"^/api/v1/transactions$"), {"USER", "ADMIN"}),
    ("GET", re.compile(r"^/api/v1/transactions/[0-9a-fA-F-]+$"), {"USER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/orders/[0-9a-fA-F-]+/transactions$"), {"ADMIN"}),
    ("PATCH", re.compile(r"^/api/v1/transactions/[0-9a-fA-F-]+/status$"), {"ADMIN"}),
    ("GET", re.compile(r"^/api/v1/users$"), {"ADMIN"}),
    ("GET", re.compile(r"^/api/v1/users/[0-9a-fA-F-]+$"), {"ADMIN"}),
    ("PATCH", re.compile(r"^/api/v1/users/[0-9a-fA-F-]+$"), {"ADMIN"}),
    ("GET", re.compile(r"^/api/v1/invoices$"), {"MANAGER", "ADMIN"}),
    ("GET", re.compile(r"^/api/v1/invoices/[0-9a-fA-F-]+$"), {"MANAGER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/invoices$"), {"MANAGER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/invoices/[0-9a-fA-F-]+/post$"), {"MANAGER", "ADMIN"}),
    ("POST", re.compile(r"^/api/v1/invoices/[0-9a-fA-F-]+/cancel$"), {"MANAGER", "ADMIN"}),
    ("GET", re.compile(r"^/api/v1/reports/stock-movements$"), {"MANAGER", "ADMIN"}),
]


class AuthAndRbacMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        method = request.method.upper()
        request.state.user = None
        request.state.session_id = None

        if not path.startswith("/api/v1"):
            return await call_next(request)

        auth_header = request.headers.get("Authorization")
        token: str | None = None
        if auth_header:
            parts = auth_header.split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
                token = parts[1].strip()
            else:
                return error_response(401, "UNAUTHORIZED", "Некорректный заголовок авторизации")

        if token:
            token_hash = hash_secret(token)
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT s.id AS session_id, s.expires_at, s.revoked_at,
                               a.id, a.email, a.full_name, a.role, a.email_confirmed, a.is_blocked
                        FROM sessions s
                        JOIN accounts a ON a.id = s.account_id
                        WHERE s.token_hash = %s
                        """,
                        (token_hash,),
                    )
                    row = cur.fetchone()

            if not row or row["revoked_at"] is not None or row["expires_at"] <= datetime.now(timezone.utc):
                return error_response(401, "UNAUTHORIZED", "Нет действующей сессии")

            if row["is_blocked"]:
                return error_response(403, "ACCOUNT_BLOCKED", "Учётная запись заблокирована")

            request.state.user = row
            request.state.session_id = row["session_id"]

        if (method, path) in GUEST_ONLY_ROUTES:
            if request.state.user is not None:
                return error_response(
                    403,
                    "ALREADY_AUTHENTICATED",
                    "Операция недоступна для вошедшей учётной записи",
                )
            return await call_next(request)

        for pub_method, pattern in PUBLIC_OR_AUTH_ROUTES:
            if method == pub_method and pattern.match(path):
                return await call_next(request)

        for rule_method, pattern, allowed_roles in ROLE_RULES:
            if method == rule_method and pattern.match(path):
                if request.state.user is None:
                    return error_response(401, "UNAUTHORIZED", "Требуется авторизация")
                if request.state.user["role"] not in allowed_roles:
                    return error_response(403, "FORBIDDEN", "Недостаточно прав доступа")
                return await call_next(request)

        return await call_next(request)
