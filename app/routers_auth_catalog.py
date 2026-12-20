from __future__ import annotations
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
from typing import Optional
from uuid import UUID
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from psycopg.errors import UniqueViolation

from app.db import get_conn
from app.errors import ApiError
from app.schemas import (
    ConfirmEmailRequest, LoginRequest, PasswordResetConfirmBody,
    PasswordResetRequestBody, ProductCreateRequest,
    ProductStatusUpdateRequest, ProductUpdateRequest, RegisterRequest,
)
from app.security import generate_code, generate_token, hash_password, hash_secret, verify_password

router = APIRouter(prefix="/api/v1")
SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "8"))


def fmt_dt(dt: Optional[datetime]) -> Optional[str]:
    return dt.astimezone(timezone(timedelta(hours=3))).isoformat() if dt else None


def fmt_money(val: Decimal | float | int) -> str:
    return f"{Decimal(str(val)):.2f}"


def serialize_product(row: dict) -> dict:
    return {
        "id": str(row["id"]), "sku": row["sku"], "name": row["name"],
        "categoryId": str(row["category_id"]), "categoryName": row["category_name"],
        "brandId": str(row["brand_id"]), "brandName": row["brand_name"],
        "description": row["description"], "ingredients": row["ingredients"],
        "size": row["size"], "shade": row["shade"], "price": fmt_money(row["price"]),
        "status": row["status"], "createdAt": fmt_dt(row["created_at"]), "updatedAt": fmt_dt(row["updated_at"]),
    }


@router.post("/auth/register", status_code=201, tags=["Auth"])
def register(body: RegisterRequest):
    email = body.email.lower().strip()
    pwd_hash = hash_password(body.password)
    code_hash = hash_secret(generate_code())
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                try:
                    cur.execute(
                        "INSERT INTO accounts (email, password_hash, full_name, role, email_confirmed, is_blocked) VALUES (%s, %s, %s, 'USER', FALSE, FALSE) RETURNING id, email",
                        (email, pwd_hash, body.fullName),
                    )
                    acc = cur.fetchone()
                except UniqueViolation:
                    raise ApiError(409, "EMAIL_ALREADY_EXISTS", "Email уже зарегистрирован")
                cur.execute(
                    "INSERT INTO account_codes (account_id, purpose, code_hash, expires_at) VALUES (%s, 'CONFIRM_EMAIL', %s, %s)",
                    (acc["id"], code_hash, expires_at),
                )
    return JSONResponse(status_code=201, content={"data": {"accountId": str(acc["id"]), "email": acc["email"]}})


@router.post("/auth/confirm-email", tags=["Auth"])
def confirm_email(body: ConfirmEmailRequest):
    email = body.email.lower().strip()
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT id, email_confirmed FROM accounts WHERE email = %s FOR UPDATE", (email,))
                acc = cur.fetchone()
                if not acc:
                    raise ApiError(404, "ACCOUNT_NOT_FOUND", "Учётной записи с указанным email нет")
                if acc["email_confirmed"]:
                    raise ApiError(409, "EMAIL_ALREADY_CONFIRMED", "Email уже подтверждён")
                cur.execute(
                    "SELECT id, code_hash, expires_at, attempts FROM account_codes WHERE account_id = %s AND purpose = 'CONFIRM_EMAIL' AND used_at IS NULL ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
                    (acc["id"],),
                )
                code_row = cur.fetchone()
                if not code_row or code_row["expires_at"] <= now:
                    raise ApiError(400, "INVALID_CODE", "Код неверен, просрочен или уже использован")
                if code_row["attempts"] >= 5:
                    raise ApiError(429, "TOO_MANY_REQUESTS", "Превышен лимит попыток")
                if code_row["code_hash"] != hash_secret(body.code):
                    new_att = code_row["attempts"] + 1
                    cur.execute("UPDATE account_codes SET attempts = %s WHERE id = %s", (new_att, code_row["id"]))
                    if new_att >= 5:
                        raise ApiError(429, "TOO_MANY_REQUESTS", "Превышен лимит попыток")
                    raise ApiError(400, "INVALID_CODE", "Код неверен")
                cur.execute("UPDATE account_codes SET used_at = %s WHERE id = %s", (now, code_row["id"]))
                cur.execute("UPDATE accounts SET email_confirmed = TRUE, updated_at = %s WHERE id = %s", (now, acc["id"]))
    return {"data": {"emailConfirmed": True}}


@router.post("/auth/login", tags=["Auth"])
def login(body: LoginRequest):
    email = body.email.lower().strip()
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM accounts WHERE email = %s", (email,))
                acc = cur.fetchone()
                if not acc or not verify_password(body.password, acc["password_hash"]):
                    raise ApiError(401, "INVALID_CREDENTIALS", "Неверная пара email и пароль")
                if not acc["email_confirmed"]:
                    raise ApiError(403, "EMAIL_NOT_CONFIRMED", "Email не подтверждён")
                if acc["is_blocked"]:
                    raise ApiError(403, "ACCOUNT_BLOCKED", "Учётная запись заблокирована")
                raw_token = generate_token()
                expires_at = now + timedelta(hours=SESSION_TTL_HOURS)
                cur.execute(
                    "INSERT INTO sessions (account_id, token_hash, expires_at) VALUES (%s, %s, %s)",
                    (acc["id"], hash_secret(raw_token), expires_at),
                )
    return {
        "data": {
            "id": str(acc["id"]), "email": acc["email"], "fullName": acc["full_name"],
            "role": acc["role"], "accessToken": raw_token, "expiresAt": fmt_dt(expires_at),
        }
    }


@router.post("/auth/password-reset/request", status_code=202, tags=["Auth"])
def request_password_reset(body: PasswordResetRequestBody):
    email = body.email.lower().strip()
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM accounts WHERE email = %s", (email,))
                acc = cur.fetchone()
                if acc:
                    cur.execute("UPDATE account_codes SET used_at = %s WHERE account_id = %s AND purpose = 'RESET_PASSWORD' AND used_at IS NULL", (now, acc["id"]))
                    cur.execute("INSERT INTO account_codes (account_id, purpose, code_hash, expires_at) VALUES (%s, 'RESET_PASSWORD', %s, %s)", (acc["id"], hash_secret(generate_code()), now + timedelta(minutes=10)))
    return JSONResponse(status_code=202, content={"data": {"accepted": True}})


@router.post("/auth/password-reset", tags=["Auth"])
def reset_password(body: PasswordResetConfirmBody):
    email = body.email.lower().strip()
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM accounts WHERE email = %s FOR UPDATE", (email,))
                acc = cur.fetchone()
                if not acc:
                    raise ApiError(404, "ACCOUNT_NOT_FOUND", "Учётной записи с указанным email нет")
                cur.execute("SELECT id, code_hash, expires_at, attempts FROM account_codes WHERE account_id = %s AND purpose = 'RESET_PASSWORD' AND used_at IS NULL ORDER BY created_at DESC LIMIT 1 FOR UPDATE", (acc["id"],))
                code_row = cur.fetchone()
                if not code_row or code_row["expires_at"] <= now:
                    raise ApiError(400, "INVALID_CODE", "Код неверен, просрочен или уже использован")
                if code_row["attempts"] >= 5:
                    raise ApiError(429, "TOO_MANY_REQUESTS", "Превышен лимит попыток")
                if code_row["code_hash"] != hash_secret(body.code):
                    new_att = code_row["attempts"] + 1
                    cur.execute("UPDATE account_codes SET attempts = %s WHERE id = %s", (new_att, code_row["id"]))
                    if new_att >= 5:
                        raise ApiError(429, "TOO_MANY_REQUESTS", "Превышен лимит попыток")
                    raise ApiError(400, "INVALID_CODE", "Код неверен")
                cur.execute("UPDATE account_codes SET used_at = %s WHERE id = %s", (now, code_row["id"]))
                cur.execute("UPDATE accounts SET password_hash = %s, updated_at = %s WHERE id = %s", (hash_password(body.newPassword), now, acc["id"]))
                cur.execute("UPDATE sessions SET revoked_at = %s WHERE account_id = %s AND revoked_at IS NULL", (now, acc["id"]))
    return {"data": {"passwordChanged": True}}


@router.post("/auth/logout", tags=["Auth"])
def logout(request: Request):
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("UPDATE sessions SET revoked_at = %s WHERE id = %s", (datetime.now(timezone.utc), request.state.session_id))
    return {"data": {"loggedOut": True}}


@router.get("/account", tags=["Account"])
def get_my_account(request: Request):
    u = request.state.user
    return {"data": {"id": str(u["id"]), "email": u["email"], "fullName": u["full_name"], "role": u["role"], "emailConfirmed": u["email_confirmed"]}}


@router.get("/categories", tags=["Directories"])
def list_categories(limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, name FROM categories ORDER BY name ASC LIMIT %s OFFSET %s", (limit, offset))
            rows = cur.fetchall()
    return {"data": [{"id": str(r["id"]), "name": r["name"]} for r in rows]}


@router.get("/brands", tags=["Directories"])
def list_brands(limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, name FROM brands ORDER BY name ASC LIMIT %s OFFSET %s", (limit, offset))
            rows = cur.fetchall()
    return {"data": [{"id": str(r["id"]), "name": r["name"]} for r in rows]}


@router.get("/products", tags=["Products"])
def list_products(
    request: Request, categoryId: Optional[UUID] = None, brandId: Optional[UUID] = None,
    minPrice: Optional[str] = None, maxPrice: Optional[str] = None, available: Optional[bool] = None,
    search: Optional[str] = Query(default=None, min_length=1, max_length=100),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
):
    conditions, params = [], []
    user = request.state.user
    if user is None or user["role"] == "USER":
        conditions.append("p.status <> 'DISCONTINUED'")
    if categoryId:
        conditions.append("p.category_id = %s")
        params.append(categoryId)
    if brandId:
        conditions.append("p.brand_id = %s")
        params.append(brandId)
    min_dec = None
    if minPrice is not None:
        try:
            min_dec = Decimal(minPrice)
            if min_dec < 0:
                raise ValueError()
        except Exception:
            raise ApiError(400, "VALIDATION_ERROR", "Некорректный minPrice")
        conditions.append("p.price >= %s")
        params.append(min_dec)
    if maxPrice is not None:
        try:
            max_dec = Decimal(maxPrice)
            if max_dec < 0 or (min_dec is not None and max_dec < min_dec):
                raise ValueError()
        except Exception:
            raise ApiError(400, "VALIDATION_ERROR", "Некорректный maxPrice")
        conditions.append("p.price <= %s")
        params.append(max_dec)
    if available is True:
        conditions.append("p.status = 'ON_SALE' AND COALESCE((SELECT SUM(pb.stock_qty - pb.reserved_qty) FROM product_batches pb WHERE pb.product_id = p.id AND pb.expiry_date >= CURRENT_DATE), 0) > 0")
    if search:
        conditions.append("(p.name ILIKE %s OR b.name ILIKE %s OR p.sku ILIKE %s)")
        like_val = f"%{search}%"
        params.extend([like_val, like_val, like_val])
    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    params.extend([limit, offset])
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"SELECT p.*, c.name AS category_name, b.name AS brand_name FROM products p JOIN categories c ON c.id = p.category_id JOIN brands b ON b.id = p.brand_id {where_clause} ORDER BY p.sku ASC LIMIT %s OFFSET %s",
                params,
            )
            rows = cur.fetchall()
    return {"data": [serialize_product(r) for r in rows]}


@router.get("/products/{product_id}", tags=["Products"])
def get_product(product_id: UUID, request: Request):
    user = request.state.user
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT p.*, c.name AS category_name, b.name AS brand_name FROM products p JOIN categories c ON c.id = p.category_id JOIN brands b ON b.id = p.brand_id WHERE p.id = %s", (product_id,))
            row = cur.fetchone()
    if not row or ((user is None or user["role"] == "USER") and row["status"] == "DISCONTINUED"):
        raise ApiError(404, "NOT_FOUND", "Товар не найден или недоступен в каталоге")
    return {"data": serialize_product(row)}


@router.post("/products", status_code=201, tags=["Products"])
def create_product(body: ProductCreateRequest):
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM categories WHERE id = %s", (body.categoryId,))
                if not cur.fetchone():
                    raise ApiError(400, "VALIDATION_ERROR", "Указанная категория не существует")
                cur.execute("SELECT id FROM brands WHERE id = %s", (body.brandId,))
                if not cur.fetchone():
                    raise ApiError(400, "VALIDATION_ERROR", "Указанный бренд не существует")
                try:
                    cur.execute(
                        "INSERT INTO products (category_id, brand_id, sku, name, description, ingredients, size, shade, price, status) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'ON_SALE') RETURNING id",
                        (body.categoryId, body.brandId, body.sku.strip(), body.name.strip(), body.description, body.ingredients, body.size.strip(), body.shade, Decimal(body.price)),
                    )
                    new_id = cur.fetchone()["id"]
                except UniqueViolation:
                    raise ApiError(409, "SKU_ALREADY_EXISTS", "Артикул занят")
                cur.execute("SELECT p.*, c.name AS category_name, b.name AS brand_name FROM products p JOIN categories c ON c.id = p.category_id JOIN brands b ON b.id = p.brand_id WHERE p.id = %s", (new_id,))
                row = cur.fetchone()
    return JSONResponse(status_code=201, content={"data": serialize_product(row)})


@router.patch("/products/{product_id}", tags=["Products"])
def update_product(product_id: UUID, body: ProductUpdateRequest):
    updates = body.model_dump(exclude_unset=True)
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM products WHERE id = %s FOR UPDATE", (product_id,))
                if not cur.fetchone():
                    raise ApiError(404, "NOT_FOUND", "Товар не найден")
                if "categoryId" in updates:
                    cur.execute("SELECT id FROM categories WHERE id = %s", (updates["categoryId"],))
                    if not cur.fetchone():
                        raise ApiError(400, "VALIDATION_ERROR", "Указанная категория не существует")
                if "brandId" in updates:
                    cur.execute("SELECT id FROM brands WHERE id = %s", (updates["brandId"],))
                    if not cur.fetchone():
                        raise ApiError(400, "VALIDATION_ERROR", "Указанный бренд не существует")
                col_map = {"sku": "sku", "name": "name", "categoryId": "category_id", "brandId": "brand_id", "description": "description", "ingredients": "ingredients", "size": "size", "shade": "shade", "price": "price"}
                set_parts, params = ["updated_at = %s"], [now]
                for key, val in updates.items():
                    set_parts.append(f"{col_map[key]} = %s")
                    params.append(Decimal(val) if key == "price" else val)
                params.append(product_id)
                try:
                    cur.execute(f"UPDATE products SET {', '.join(set_parts)} WHERE id = %s", params)
                except UniqueViolation:
                    raise ApiError(409, "SKU_ALREADY_EXISTS", "Артикул занят")
                cur.execute("SELECT p.*, c.name AS category_name, b.name AS brand_name FROM products p JOIN categories c ON c.id = p.category_id JOIN brands b ON b.id = p.brand_id WHERE p.id = %s", (product_id,))
                row = cur.fetchone()
    return {"data": serialize_product(row)}


@router.patch("/products/{product_id}/status", tags=["Products"])
def update_product_status(product_id: UUID, body: ProductStatusUpdateRequest):
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM products WHERE id = %s FOR UPDATE", (product_id,))
                if not cur.fetchone():
                    raise ApiError(404, "NOT_FOUND", "Товар не найден")
                cur.execute("UPDATE products SET status = %s, updated_at = %s WHERE id = %s", (body.status, now, product_id))
                cur.execute("SELECT p.*, c.name AS category_name, b.name AS brand_name FROM products p JOIN categories c ON c.id = p.category_id JOIN brands b ON b.id = p.brand_id WHERE p.id = %s", (product_id,))
                row = cur.fetchone()
    return {"data": serialize_product(row)}


@router.get("/products/{product_id}/batches", tags=["Products"])
def get_product_batches(product_id: UUID):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM products WHERE id = %s", (product_id,))
            if not cur.fetchone():
                raise ApiError(404, "NOT_FOUND", "Товар не найден")
            cur.execute("SELECT * FROM product_batches WHERE product_id = %s ORDER BY expiry_date ASC, batch_number ASC", (product_id,))
            rows = cur.fetchall()
    return {"data": [{"id": str(r["id"]), "batchNumber": r["batch_number"], "expiryDate": r["expiry_date"].isoformat(), "stockQty": r["stock_qty"], "reservedQty": r["reserved_qty"], "createdAt": fmt_dt(r["created_at"]), "updatedAt": fmt_dt(r["updated_at"])} for r in rows]}
