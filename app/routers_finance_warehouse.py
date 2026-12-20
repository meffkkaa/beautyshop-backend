from __future__ import annotations
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Optional
from uuid import UUID
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from psycopg.errors import UniqueViolation
from app.db import get_conn
from app.errors import ApiError
from app.schemas import InvoiceCreateRequest, TransactionCreateRequest, TransactionStatusUpdateRequest, UserUpdateRequest

router = APIRouter(prefix="/api/v1")

def fmt_dt(dt: Optional[datetime]) -> Optional[str]:
    return dt.astimezone(timezone(timedelta(hours=3))).isoformat() if dt else None

def fmt_money(val: Decimal | float | int) -> str:
    return f"{Decimal(str(val)):.2f}"

def serialize_transaction(row: dict) -> dict:
    return {
        "id": str(row["id"]), "orderId": str(row["order_id"]), "accountId": str(row["account_id"]),
        "type": row["type"], "amount": fmt_money(row["amount"]), "status": row["status"],
        "comment": row["comment"], "postedAt": fmt_dt(row["posted_at"]),
        "createdAt": fmt_dt(row["created_at"]), "updatedAt": fmt_dt(row["updated_at"]),
    }

def serialize_invoice(row: dict, items: Optional[list[dict]] = None) -> dict:
    data = {
        "id": str(row["id"]), "number": row["number"], "documentDate": row["document_date"].isoformat(),
        "type": row["type"], "counterparty": row["counterparty"], "totalAmount": fmt_money(row["total_amount"]),
        "status": row["status"], "createdAt": fmt_dt(row["created_at"]), "updatedAt": fmt_dt(row["updated_at"]),
    }
    if items is not None:
        data["items"] = items
    return data

@router.get("/transactions", tags=["Transactions"])
def list_transactions(request: Request, type: Optional[str] = None, status: Optional[str] = None, from_dt: Optional[datetime] = Query(default=None, alias="from"), to_dt: Optional[datetime] = Query(default=None, alias="to")):
    if type and type not in ("CHARGE", "PAYMENT", "REFUND"):
        raise ApiError(400, "VALIDATION_ERROR", "Некорректный тип транзакции")
    if status and status not in ("CREATED", "POSTED", "CANCELLED"):
        raise ApiError(400, "VALIDATION_ERROR", "Некорректный статус транзакции")
    user = request.state.user
    conditions, params = [], []
    if user["role"] == "USER":
        conditions.append("account_id = %s")
        params.append(user["id"])
    if type:
        conditions.append("type = %s")
        params.append(type)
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
            cur.execute(f"SELECT * FROM transactions {where_sql} ORDER BY created_at DESC", params)
            rows = cur.fetchall()
    return {"data": [serialize_transaction(r) for r in rows]}

@router.get("/transactions/{tx_id}", tags=["Transactions"])
def get_transaction(tx_id: UUID, request: Request):
    user = request.state.user
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM transactions WHERE id = %s", (tx_id,))
            row = cur.fetchone()
    if not row:
        raise ApiError(404, "NOT_FOUND", "Транзакция не найдена")
    if user["role"] == "USER" and row["account_id"] != user["id"]:
        raise ApiError(403, "FORBIDDEN", "Запрошена чужая запись")
    return {"data": serialize_transaction(row)}

@router.post("/orders/{order_id}/transactions", status_code=201, tags=["Transactions"])
def create_transaction(order_id: UUID, body: TransactionCreateRequest):
    now = datetime.now(timezone.utc)
    amt = Decimal(body.amount)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE", (order_id,))
                order_row = cur.fetchone()
                if not order_row:
                    raise ApiError(404, "NOT_FOUND", "Заказ не найден")
                order_total = Decimal(str(order_row["quantity"])) * Decimal(str(order_row["unit_price"]))
                cur.execute("SELECT COALESCE(SUM(CASE WHEN type='PAYMENT' AND status='POSTED' THEN amount ELSE 0 END),0) AS paid, COALESCE(SUM(CASE WHEN type='REFUND' AND status='POSTED' THEN amount ELSE 0 END),0) AS refunded FROM transactions WHERE order_id = %s", (order_id,))
                sums = cur.fetchone()
                paid, refunded = Decimal(str(sums["paid"])), Decimal(str(sums["refunded"]))
                if body.type == "PAYMENT":
                    if order_row["status"] in ("CANCELLED", "RETURNED"):
                        raise ApiError(409, "AMOUNT_CONFLICT", "Оплата для отменённого или возвращённого заказа запрещена")
                    if paid + amt > order_total:
                        raise ApiError(409, "AMOUNT_CONFLICT", "Оплата превышает стоимость заказа")
                    cur.execute("UPDATE transactions SET status='POSTED', posted_at=%s, updated_at=%s WHERE order_id=%s AND type='CHARGE' AND status='CREATED'", (now, now, order_id))
                elif body.type == "REFUND":
                    if order_row["status"] not in ("CANCELLED", "RETURNED"):
                        raise ApiError(409, "AMOUNT_CONFLICT", "Возврат допускается только для отменённого или возвращённого заказа")
                    if refunded + amt > paid:
                        raise ApiError(409, "AMOUNT_CONFLICT", "Сумма возврата превышает фактически оплаченные средства")
                cur.execute("INSERT INTO transactions (account_id, order_id, type, amount, status, comment, created_at, updated_at) VALUES (%s, %s, %s, %s, 'CREATED', %s, %s, %s) RETURNING *", (order_row["account_id"], order_id, body.type, amt, body.comment, now, now))
                tx_row = cur.fetchone()
    return JSONResponse(status_code=201, content={"data": serialize_transaction(tx_row)})

@router.patch("/transactions/{tx_id}/status", tags=["Transactions"])
def update_transaction_status(tx_id: UUID, body: TransactionStatusUpdateRequest):
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM transactions WHERE id = %s FOR UPDATE", (tx_id,))
                tx = cur.fetchone()
                if not tx:
                    raise ApiError(404, "NOT_FOUND", "Транзакция не найдена")
                if tx["status"] == "CANCELLED" or tx["status"] == body.status:
                    raise ApiError(409, "INVALID_STATE", "Переход недопустим в текущем состоянии")
                cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE", (tx["order_id"],))
                order_row = cur.fetchone()
                order_total = Decimal(str(order_row["quantity"])) * Decimal(str(order_row["unit_price"]))
                cur.execute("SELECT COALESCE(SUM(CASE WHEN type='PAYMENT' AND status='POSTED' THEN amount ELSE 0 END),0) AS paid, COALESCE(SUM(CASE WHEN type='REFUND' AND status='POSTED' THEN amount ELSE 0 END),0) AS refunded FROM transactions WHERE order_id = %s", (tx["order_id"],))
                sums = cur.fetchone()
                paid, refunded = Decimal(str(sums["paid"])), Decimal(str(sums["refunded"]))
                if tx["type"] == "CHARGE" and body.status == "CANCELLED" and (paid > 0 or refunded > 0):
                    raise ApiError(409, "AMOUNT_CONFLICT", "Нельзя отменить начисление при наличии оплат или возвратов")
                if body.status == "POSTED":
                    if tx["type"] == "PAYMENT":
                        if order_row["status"] in ("CANCELLED", "RETURNED") or paid + Decimal(str(tx["amount"])) > order_total:
                            raise ApiError(409, "AMOUNT_CONFLICT", "Конфликт оплаты заказа")
                    elif tx["type"] == "REFUND":
                        if order_row["status"] not in ("CANCELLED", "RETURNED") or refunded + Decimal(str(tx["amount"])) > paid:
                            raise ApiError(409, "AMOUNT_CONFLICT", "Конфликт возврата средств")
                posted_at = now if body.status == "POSTED" else None
                cur.execute("UPDATE transactions SET status = %s, posted_at = %s, updated_at = %s WHERE id = %s RETURNING *", (body.status, posted_at, now, tx_id))
                updated_tx = cur.fetchone()
    return {"data": serialize_transaction(updated_tx)}


@router.get("/users", tags=["Users"])
def list_users():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, email, full_name, role, email_confirmed, is_blocked FROM accounts ORDER BY created_at ASC")
            rows = cur.fetchall()
    return {"data": [{"id": str(r["id"]), "email": r["email"], "fullName": r["full_name"], "role": r["role"], "emailConfirmed": r["email_confirmed"], "isBlocked": r["is_blocked"]} for r in rows]}


@router.get("/users/{user_id}", tags=["Users"])
def get_user(user_id: UUID):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, email, full_name, role, email_confirmed, is_blocked FROM accounts WHERE id = %s", (user_id,))
            r = cur.fetchone()
    if not r:
        raise ApiError(404, "NOT_FOUND", "Пользователь не найден")
    return {"data": {"id": str(r["id"]), "email": r["email"], "fullName": r["full_name"], "role": r["role"], "emailConfirmed": r["email_confirmed"], "isBlocked": r["is_blocked"]}}


@router.patch("/users/{user_id}", tags=["Users"])
def update_user(user_id: UUID, body: UserUpdateRequest):
    updates = body.model_dump(exclude_unset=True)
    now = datetime.now(timezone.utc)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM accounts WHERE id = %s FOR UPDATE", (user_id,))
                if not cur.fetchone():
                    raise ApiError(404, "NOT_FOUND", "Пользователь не найден")
                set_parts, params = ["updated_at = %s"], [now]
                if "fullName" in updates:
                    set_parts.append("full_name = %s")
                    params.append(updates["fullName"].strip())
                if "isBlocked" in updates:
                    set_parts.append("is_blocked = %s")
                    params.append(updates["isBlocked"])
                    if updates["isBlocked"]:
                        cur.execute("UPDATE sessions SET revoked_at = %s WHERE account_id = %s AND revoked_at IS NULL", (now, user_id))
                params.append(user_id)
                cur.execute(f"UPDATE accounts SET {', '.join(set_parts)} WHERE id = %s RETURNING id, email, full_name, role, email_confirmed, is_blocked", params)
                r = cur.fetchone()
    return {"data": {"id": str(r["id"]), "email": r["email"], "fullName": r["full_name"], "role": r["role"], "emailConfirmed": r["email_confirmed"], "isBlocked": r["is_blocked"]}}


@router.get("/invoices", tags=["Invoices"])
def list_invoices(type: Optional[str] = None, status: Optional[str] = None, dateFrom: Optional[date] = None, dateTo: Optional[date] = None, counterparty: Optional[str] = None):
    if type and type not in ("RECEIPT", "EXPENSE"):
        raise ApiError(400, "VALIDATION_ERROR", "Некорректный тип накладной")
    if status and status not in ("DRAFT", "POSTED", "CANCELLED"):
        raise ApiError(400, "VALIDATION_ERROR", "Некорректный статус накладной")
    conditions, params = [], []
    if type:
        conditions.append("type = %s")
        params.append(type)
    if status:
        conditions.append("status = %s")
        params.append(status)
    if dateFrom:
        conditions.append("document_date >= %s")
        params.append(dateFrom)
    if dateTo:
        conditions.append("document_date <= %s")
        params.append(dateTo)
    if counterparty:
        conditions.append("counterparty ILIKE %s")
        params.append(f"%{counterparty}%")
    where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT * FROM invoices {where_sql} ORDER BY document_date DESC, created_at DESC", params)
            rows = cur.fetchall()
    return {"data": [serialize_invoice(r) for r in rows]}


@router.get("/invoices/{invoice_id}", tags=["Invoices"])
def get_invoice(invoice_id: UUID):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM invoices WHERE id = %s", (invoice_id,))
            inv = cur.fetchone()
            if not inv:
                raise ApiError(404, "NOT_FOUND", "Накладная не найдена")
            cur.execute("SELECT ii.batch_id, p.sku AS product_sku, ii.quantity, ii.unit_price FROM invoice_items ii JOIN product_batches pb ON pb.id = ii.batch_id JOIN products p ON p.id = pb.product_id WHERE ii.invoice_id = %s", (invoice_id,))
            items = [{"batchId": str(r["batch_id"]), "productSku": r["product_sku"], "quantity": r["quantity"], "unitPrice": fmt_money(r["unit_price"])} for r in cur.fetchall()]
    return {"data": serialize_invoice(inv, items)}


@router.post("/invoices", status_code=201, tags=["Invoices"])
def create_invoice(body: InvoiceCreateRequest):
    now = datetime.now(timezone.utc)
    total_amount = sum(Decimal(str(it.quantity)) * Decimal(it.unitPrice) for it in body.items)
    with get_conn() as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                try:
                    cur.execute("INSERT INTO invoices (number, document_date, type, counterparty, total_amount, status, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, 'DRAFT', %s, %s) RETURNING *", (body.number.strip(), body.documentDate, body.type, body.counterparty.strip(), total_amount, now, now))
                    inv = cur.fetchone()
                except UniqueViolation:
                    raise ApiError(409, "INVALID_STATE", "Накладная с таким номером уже существует")
                for it in body.items:
                    cur.execute("SELECT id FROM products WHERE id = %s", (it.productId,))
                    if not cur.fetchone():
                        raise ApiError(400, "VALIDATION_ERROR", "Товар в позиции не найден")
                    cur.execute("SELECT id FROM product_batches WHERE product_id = %s AND batch_number = %s", (it.productId, it.batchNumber.strip()))
                    batch = cur.fetchone()
                    if not batch:
                        if body.type != "RECEIPT" or not it.expiryDate:
                            raise ApiError(400, "VALIDATION_ERROR", "Партия не найдена или не указан срок годности для прихода")
                        cur.execute("INSERT INTO product_batches (product_id, batch_number, expiry_date, stock_qty, reserved_qty, created_at, updated_at) VALUES (%s, %s, %s, 0, 0, %s, %s) RETURNING id", (it.productId, it.batchNumber.strip(), it.expiryDate, now, now))
                        batch = cur.fetchone()
                    cur.execute("INSERT INTO invoice_items (invoice_id, batch_id, quantity, unit_price) VALUES (%s, %s, %s, %s)", (inv["id"], batch["id"], it.quantity, Decimal(it.unitPrice)))
    return JSONResponse(status_code=201, content={"data": serialize_invoice(inv)})


@router.get("/reports/stock-movements", tags=["Reports"])
def report_stock_movements(dateFrom: date, dateTo: date, productId: Optional[UUID] = None):
    if dateFrom > dateTo:
        raise ApiError(400, "VALIDATION_ERROR", "dateFrom не может быть больше dateTo")
    conditions = ["sm.created_at::date >= %s", "sm.created_at::date <= %s"]
    params = [dateFrom, dateTo]
    if productId:
        conditions.append("p.id = %s")
        params.append(productId)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT p.sku AS product_sku, pb.batch_number, sm.type, sm.quantity, sm.created_at FROM stock_movements sm JOIN invoice_items ii ON ii.id = sm.invoice_item_id JOIN product_batches pb ON pb.id = ii.batch_id JOIN products p ON p.id = pb.product_id WHERE {' AND '.join(conditions)} ORDER BY sm.created_at ASC", params)
            rows = cur.fetchall()
    return {"data": [{"productSku": r["product_sku"], "batchNumber": r["batch_number"], "type": r["type"], "quantity": r["quantity"], "createdAt": fmt_dt(r["created_at"])} for r in rows]}
