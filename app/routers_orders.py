from __future__ import annotations
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Optional
from uuid import UUID
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from app.db import get_conn
from app.errors import ApiError
from app.schemas import OrderCreateRequest, OrderReturnRequest, OrderUpdateRequest

router = APIRouter(prefix="/api/v1")

def fmt_dt(dt: Optional[datetime]) -> Optional[str]:
    return dt.astimezone(timezone(timedelta(hours=3))).isoformat() if dt else None

def fmt_money(val: Decimal | float | int) -> str:
    return f"{Decimal(str(val)):.2f}"

def serialize_order(row: dict) -> dict:
    total = Decimal(str(row["quantity"])) * Decimal(str(row["unit_price"]))
    return {
        "id": str(row["id"]), "accountId": str(row["account_id"]), "productId": str(row["product_id"]),
        "quantity": row["quantity"], "unitPrice": fmt_money(row["unit_price"]), "totalAmount": fmt_money(total),
        "status": row["status"], "confirmedAt": fmt_dt(row["confirmed_at"]), "issuedAt": fmt_dt(row["issued_at"]),
        "createdAt": fmt_dt(row["created_at"]), "updatedAt": fmt_dt(row["updated_at"]),
    }

def _allocate_batches_fefo(cur, product_id: UUID, needed_qty: int, order_id: UUID) -> None:
    cur.execute(
        "SELECT id, stock_qty, reserved_qty FROM product_batches WHERE product_id = %s AND expiry_date >= CURRENT_DATE AND (stock_qty - reserved_qty) > 0 ORDER BY expiry_date ASC, batch_number ASC FOR UPDATE",
        (product_id,),
    )
    batches = cur.fetchall()
    if sum(b["stock_qty"] - b["reserved_qty"] for b in batches) < needed_qty:
        raise ApiError(409, "INSUFFICIENT_STOCK", "Доступного количества товара не хватает")
    rem = needed_qty
    for b in batches:
        if rem <= 0:
            break
        take = min(b["stock_qty"] - b["reserved_qty"], rem)
        cur.execute("UPDATE product_batches SET reserved_qty = reserved_qty + %s, updated_at = NOW() WHERE id = %s", (take, b["id"]))
        cur.execute("INSERT INTO order_reservations (order_id, batch_id, quantity) VALUES (%s, %s, %s)", (order_id, b["id"], take))
        rem -= take

def _release_order_reservations(cur, order_id: UUID) -> None:
    cur.execute("SELECT batch_id, quantity FROM order_reservations WHERE order_id = %s FOR UPDATE", (order_id,))
    for r in cur.fetchall():
        cur.execute("UPDATE product_batches SET reserved_qty = GREATEST(0, reserved_qty - %s), updated_at = NOW() WHERE id = %s", (r["quantity"], r["batch_id"]))
    cur.execute("DELETE FROM order_reservations WHERE order_id = %s", (order_id,))

@router.post("/orders", status_code=201, tags=["Orders"])
def create_order(body: OrderCreateRequest, request: Request):
    user = request.state.user
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT id, price, status FROM products WHERE id = %s FOR UPDATE", (body.productId,))
                prod = cur.fetchone()
                if not prod or prod["status"] == "DISCONTINUED":
                    raise ApiError(404, "NOT_FOUND", "Товар не найден или недоступен в каталоге")
                if prod["status"] != "ON_SALE":
                    raise ApiError(409, "INVALID_STATE", "Товар не продаётся")
                cur.execute(
                    "INSERT INTO orders (account_id, product_id, quantity, unit_price, status, created_at, updated_at) VALUES (%s, %s, %s, %s, 'NEW', %s, %s) RETURNING *",
                    (user["id"], prod["id"], body.quantity, prod["price"], now, now),
                )
                order_row = cur.fetchone()
                _allocate_batches_fefo(cur, prod["id"], body.quantity, order_row["id"])
                total_amount = Decimal(str(body.quantity)) * Decimal(str(prod["price"]))
                cur.execute(
                    "INSERT INTO transactions (account_id, order_id, type, amount, status, comment, created_at, updated_at) VALUES (%s, %s, 'CHARGE', %s, 'CREATED', 'Начисление за заказ', %s, %s)",
                    (user["id"], order_row["id"], total_amount, now, now),
                )
    return JSONResponse(status_code=201, content={"data": serialize_order(order_row)})

@router.patch("/orders/{order_id}", tags=["Orders"])
def update_order(order_id: UUID, body: OrderUpdateRequest, request: Request):
    user = request.state.user
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE", (order_id,))
                order_row = cur.fetchone()
                if not order_row:
                    raise ApiError(404, "NOT_FOUND", "Заказ не найден")
                if order_row["account_id"] != user["id"]:
                    raise ApiError(403, "FORBIDDEN", "Запрошен чужой заказ")
                if order_row["status"] != "NEW":
                    raise ApiError(409, "INVALID_STATE", "Изменение возможно только для заказа в статусе NEW")
                cur.execute("SELECT 1 FROM transactions WHERE order_id = %s AND type = 'PAYMENT' AND status = 'POSTED'", (order_id,))
                if cur.fetchone():
                    raise ApiError(409, "AMOUNT_CONFLICT", "По заказу есть проведённая оплата")
                _release_order_reservations(cur, order_id)
                _allocate_batches_fefo(cur, order_row["product_id"], body.quantity, order_id)
                cur.execute("UPDATE orders SET quantity = %s, updated_at = %s WHERE id = %s RETURNING *", (body.quantity, now, order_id))
                updated_order = cur.fetchone()
                new_total = Decimal(str(body.quantity)) * Decimal(str(updated_order["unit_price"]))
                cur.execute("UPDATE transactions SET amount = %s, updated_at = %s WHERE order_id = %s AND type = 'CHARGE' AND status = 'CREATED'", (new_total, now, order_id))
    return {"data": serialize_order(updated_order)}

@router.get("/orders", tags=["Orders"])
def list_orders(request: Request, status: Optional[str] = None, from_dt: Optional[datetime] = Query(default=None, alias="from"), to_dt: Optional[datetime] = Query(default=None, alias="to")):
    if status and status not in ("NEW", "CONFIRMED", "ISSUED", "CANCELLED", "RETURNED"):
        raise ApiError(400, "VALIDATION_ERROR", "Некорректный статус заказа")
    user = request.state.user
    conditions, params = [], []
    if user["role"] == "USER":
        conditions.append("account_id = %s")
        params.append(user["id"])
    if status:
        conditions.append("status = %s")
        params.append(status)
    if from_dt:
        conditions.append("created_at >= %s")
        params.append(from_dt)
    if to_dt:
        conditions.append("created_at <= %s")
        params.append(to_dt)
    where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT * FROM orders {where_sql} ORDER BY created_at DESC", params)
            rows = cur.fetchall()
    return {"data": [serialize_order(r) for r in rows]}

@router.get("/orders/{order_id}", tags=["Orders"])
def get_order(order_id: UUID, request: Request):
    user = request.state.user
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM orders WHERE id = %s", (order_id,))
            row = cur.fetchone()
    if not row:
        raise ApiError(404, "NOT_FOUND", "Заказ не найден")
    if user["role"] == "USER" and row["account_id"] != user["id"]:
        raise ApiError(403, "FORBIDDEN", "Запрошен чужой заказ")
    return {"data": serialize_order(row)}

@router.post("/orders/{order_id}/confirm", tags=["Orders"])
def confirm_order(order_id: UUID):
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE", (order_id,))
                order_row = cur.fetchone()
                if not order_row:
                    raise ApiError(404, "NOT_FOUND", "Заказ не найден")
                if order_row["status"] != "NEW":
                    raise ApiError(409, "INVALID_STATE", "Подтверждение допустимо только для статуса NEW")
                order_total = Decimal(str(order_row["quantity"])) * Decimal(str(order_row["unit_price"]))
                cur.execute("SELECT COALESCE(SUM(amount), 0) AS paid FROM transactions WHERE order_id = %s AND type = 'PAYMENT' AND status = 'POSTED'", (order_id,))
                if Decimal(str(cur.fetchone()["paid"])) < order_total:
                    raise ApiError(409, "AMOUNT_CONFLICT", "Оплата неполная")
                cur.execute("SELECT batch_id, quantity FROM order_reservations WHERE order_id = %s FOR UPDATE", (order_id,))
                reservations = cur.fetchall()
                if not reservations:
                    raise ApiError(409, "INVALID_STATE", "Отсутствуют резервы по заказу")
                inv_number = f"EXP-{str(order_id)[:8].upper()}"
                cur.execute("INSERT INTO invoices (number, document_date, type, counterparty, total_amount, status, created_at, updated_at) VALUES (%s, CURRENT_DATE, 'EXPENSE', 'Продажа через интернет-магазин', %s, 'POSTED', %s, %s) RETURNING id", (inv_number, order_total, now, now))
                inv_id = cur.fetchone()["id"]
                for r in reservations:
                    cur.execute("UPDATE product_batches SET stock_qty = stock_qty - %s, reserved_qty = reserved_qty - %s, updated_at = %s WHERE id = %s", (r["quantity"], r["quantity"], now, r["batch_id"]))
                    cur.execute("INSERT INTO invoice_items (invoice_id, batch_id, quantity, unit_price) VALUES (%s, %s, %s, %s) RETURNING id", (inv_id, r["batch_id"], r["quantity"], order_row["unit_price"]))
                    item_id = cur.fetchone()["id"]
                    cur.execute("INSERT INTO stock_movements (invoice_item_id, type, quantity, created_at) VALUES (%s, 'WRITEOFF', %s, %s)", (item_id, r["quantity"], now))
                cur.execute("DELETE FROM order_reservations WHERE order_id = %s", (order_id,))
                cur.execute("UPDATE orders SET status = 'CONFIRMED', invoice_id = %s, confirmed_at = %s, updated_at = %s WHERE id = %s RETURNING *", (inv_id, now, now, order_id))
                updated_order = cur.fetchone()
    return {"data": serialize_order(updated_order)}

@router.post("/orders/{order_id}/issue", tags=["Orders"])
def issue_order(order_id: UUID):
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE", (order_id,))
                order_row = cur.fetchone()
                if not order_row:
                    raise ApiError(404, "NOT_FOUND", "Заказ не найден")
                if order_row["status"] != "CONFIRMED":
                    raise ApiError(409, "INVALID_STATE", "Выдача возможна только для подтверждённого заказа")
                cur.execute("UPDATE orders SET status = 'ISSUED', issued_at = %s, updated_at = %s WHERE id = %s RETURNING *", (now, now, order_id))
                updated_order = cur.fetchone()
    return {"data": serialize_order(updated_order)}

@router.post("/orders/{order_id}/reallocate", tags=["Orders"])
def reallocate_order(order_id: UUID):
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE", (order_id,))
                order_row = cur.fetchone()
                if not order_row:
                    raise ApiError(404, "NOT_FOUND", "Заказ не найден")
                if order_row["status"] != "NEW":
                    raise ApiError(409, "INVALID_STATE", "Перераспределение возможно только до списания")
                _release_order_reservations(cur, order_id)
                _allocate_batches_fefo(cur, order_row["product_id"], order_row["quantity"], order_id)
                cur.execute("UPDATE orders SET updated_at = %s WHERE id = %s RETURNING *", (now, order_id))
                updated_order = cur.fetchone()
    return {"data": serialize_order(updated_order)}

@router.post("/orders/{order_id}/return", tags=["Orders"])
def return_order(order_id: UUID, body: OrderReturnRequest):
    if not body.accepted:
        raise ApiError(400, "VALIDATION_ERROR", "Возврат должен быть подтверждён (accepted: true)")
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE", (order_id,))
                order_row = cur.fetchone()
                if not order_row:
                    raise ApiError(404, "NOT_FOUND", "Заказ не найден")
                if order_row["status"] != "ISSUED":
                    raise ApiError(409, "INVALID_STATE", "Возврат возможен только после выдачи")
                cur.execute("UPDATE orders SET status = 'RETURNED', updated_at = %s WHERE id = %s RETURNING *", (now, order_id))
                updated_order = cur.fetchone()
    return {"data": serialize_order(updated_order)}
