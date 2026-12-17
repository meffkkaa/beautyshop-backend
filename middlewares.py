import time
from typing import Dict, List, Any
from fastapi import Request, HTTPException, Depends
from fastapi.responses import JSONResponse
from database import get_conn, hash_token

RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX = 60
_rate_buckets: Dict[str, List[float]] = {}

ROLE_RULES = [
    ("POST", "/api/v1/products", {"ADMIN"}),
    ("PATCH", "/api/v1/products/", {"ADMIN"}),
    ("POST", "/api/v1/orders", {"USER"}),
    ("GET", "/api/v1/users", {"ADMIN"}),
    ("PATCH", "/api/v1/users/", {"ADMIN"}),
    ("GET", "/api/v1/invoices", {"MANAGER", "ADMIN"}),
    ("POST", "/api/v1/invoices", {"MANAGER", "ADMIN"}),
    ("GET", "/api/v1/reports/", {"MANAGER", "ADMIN"}),
]

GUEST_ONLY_PATHS = {
    "/api/v1/auth/register",
    "/api/v1/auth/confirm-email",
    "/api/v1/auth/login",
    "/api/v1/auth/password-reset/request",
    "/api/v1/auth/password-reset/confirm",
}


async def rate_limit_middleware(request: Request, call_next):
    if request.url.path in ("/docs", "/openapi.json", "/redoc"):
        return await call_next(request)
    client_ip = request.client.host if request.client else "unknown"
    key = f"{client_ip}:{request.url.path}"
    now = time.time()
    timestamps = [t for t in _rate_buckets.get(key, []) if now - t < RATE_LIMIT_WINDOW]
    if len(timestamps) >= RATE_LIMIT_MAX:
        return JSONResponse(
            status_code=429,
            content={"code": "TOO_MANY_REQUESTS", "message": "Превышен лимит запросов"},
            headers={"Retry-After": str(RATE_LIMIT_WINDOW)},
        )
    timestamps.append(now)
    _rate_buckets[key] = timestamps
    return await call_next(request)


async def auth_rbac_middleware(request: Request, call_next):
    request.state.user = None
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1].strip()
        if token:
            with get_conn() as conn, conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT a.id, a.email, a.full_name, a.role, a.email_confirmed, a.is_blocked
                    FROM sessions s JOIN accounts a ON a.id = s.account_id
                    WHERE s.token_hash = %s AND s.revoked_at IS NULL AND s.expires_at > now()
                    """,
                    (hash_token(token),),
                )
                u = cur.fetchone()
                if u and not u["is_blocked"]:
                    request.state.user = dict(u)
                    request.state.token_hash = hash_token(token)

    if request.url.path in GUEST_ONLY_PATHS and request.state.user is not None:
        return JSONResponse(status_code=403, content={"code": "FORBIDDEN", "message": "Доступно только гостям"})

    for method, prefix, roles in ROLE_RULES:
        if request.method == method and request.url.path.startswith(prefix):
            if request.state.user is None:
                return JSONResponse(status_code=401, content={"code": "UNAUTHORIZED", "message": "Требуется авторизация"})
            if request.state.user["role"] not in roles:
                return JSONResponse(status_code=403, content={"code": "FORBIDDEN", "message": "Недостаточно прав доступа"})

    return await call_next(request)


def req_user(request: Request) -> Dict[str, Any]:
    if not request.state.user:
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    return request.state.user


def req_roles(roles: set):
    def dep(u: Dict[str, Any] = Depends(req_user)):
        if u["role"] not in roles:
            raise HTTPException(status_code=403, detail="Недостаточно прав доступа")
        return u
    return dep

