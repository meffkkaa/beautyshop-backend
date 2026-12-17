import time
import secrets
import yaml
from datetime import date
from decimal import Decimal
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, Request, HTTPException, Depends
from pydantic import BaseModel, EmailStr, Field

from database import get_conn, hash_password, verify_password, hash_token, serialize_row
from middlewares import rate_limit_middleware, auth_rbac_middleware, req_user, req_roles

app = FastAPI(
    title="BeautyShop REST API",
    version="1.0.0",
    description="Информационная система магазина косметики BeautyShop",
)

app.middleware("http")(rate_limit_middleware)
app.middleware("http")(auth_rbac_middleware)


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)
    full_name: str = Field(min_length=1, max_length=200)


class ConfirmIn(BaseModel):
    email: EmailStr
    code: str


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class AccountPatchIn(BaseModel):
    full_name: str = Field(min_length=1, max_length=200)


class ProductIn(BaseModel):
    category_id: str
    brand_id: str
    sku: str
    name: str
    description: str = ""
    ingredients: str = ""
    size: str
    shade: Optional[str] = None
    price: float = Field(ge=0)
    status: str = "ON_SALE"


class ProductPatchIn(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    price: Optional[float] = Field(default=None, ge=0)
    status: Optional[str] = None


class OrderIn(BaseModel):
    product_id: str
    quantity: int = Field(gt=0)


class TxIn(BaseModel):
    type: str
    amount: float = Field(gt=0)
    comment: Optional[str] = None


class TxStatusIn(BaseModel):
    status: str


class UserPatchIn(BaseModel):
    role: Optional[str] = None
    is_blocked: Optional[bool] = None


class InvItemIn(BaseModel):
    batch_id: str
    quantity: int = Field(gt=0)
    unit_price: float = Field(ge=0)


class InvIn(BaseModel):
    number: str
    document_date: date
    type: str
    counterparty: str
    items: List[InvItemIn]


@app.post("/api/v1/auth/register", status_code=201, tags=["Auth"])
def register(d: RegisterIn):
    code = f"{secrets.randbelow(900000) + 100000}"
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM accounts WHERE email=%s", (d.email.lower(),))
        if cur.fetchone():
            raise HTTPException(409, "Email уже зарегистрирован")
        cur.execute(
            "INSERT INTO accounts (email,password_hash,full_name,role) VALUES (%s,%s,%s,'USER') RETURNING id,email,full_name,role,email_confirmed,is_blocked",
            (d.email.lower(), hash_password(d.password), d.full_name.strip()),
        )
        acc = serialize_row(dict(cur.fetchone()))
        cur.execute(
            "INSERT INTO account_codes (account_id,purpose,code_hash,expires_at) VALUES (%s,'EMAIL_CONFIRM',%s,now()+interval '15 minutes')",
            (acc["id"], hash_token(code)),
        )
        conn.commit()
    return {"account": acc, "dev_code": code}


@app.post("/api/v1/auth/confirm-email", tags=["Auth"])
def confirm_email(d: ConfirmIn):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM accounts WHERE email=%s", (d.email.lower(),))
        acc = cur.fetchone()
        if not acc:
            raise HTTPException(404, "Пользователь не найден")
        cur.execute(
            "SELECT * FROM account_codes WHERE account_id=%s AND purpose='EMAIL_CONFIRM' AND used_at IS NULL AND expires_at>now() ORDER BY created_at DESC LIMIT 1",
            (acc["id"],),
        )
        rec = cur.fetchone()
        if not rec or rec["code_hash"] != hash_token(d.code):
            raise HTTPException(400, "Неверный или просроченный код")
        cur.execute("UPDATE account_codes SET used_at=now() WHERE id=%s", (rec["id"],))
        cur.execute("UPDATE accounts SET email_confirmed=TRUE WHERE id=%s", (acc["id"],))
        conn.commit()
    return {"status": "confirmed"}


@app.post("/api/v1/auth/login", tags=["Auth"])
def login(d: LoginIn):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM accounts WHERE email=%s", (d.email.lower(),))
        acc = cur.fetchone()
        if not acc or not verify_password(d.password, acc["password_hash"]):
            raise HTTPException(401, "Неверный email или пароль")
        if acc["is_blocked"] or not acc["email_confirmed"]:
            raise HTTPException(403, "Доступ запрещён")
        tok = secrets.token_urlsafe(32)
        cur.execute(
            "INSERT INTO sessions (account_id,token_hash,expires_at) VALUES (%s,%s,now()+interval '24 hours')",
            (acc["id"], hash_token(tok)),
        )
        conn.commit()
    return {
        "access_token": tok,
        "token_type": "Bearer",
        "user": {"id": str(acc["id"]), "email": acc["email"], "full_name": acc["full_name"], "role": acc["role"]},
    }


@app.post("/api/v1/auth/logout", tags=["Auth"])
def logout(request: Request, u=Depends(req_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE sessions SET revoked_at=now() WHERE token_hash=%s", (request.state.token_hash,))
        conn.commit()
    return {"status": "logged_out"}


@app.get("/api/v1/account", tags=["Account"])
def get_me(u=Depends(req_user)):
    return serialize_row(u)


@app.patch("/api/v1/account", tags=["Account"])
def patch_me(d: AccountPatchIn, u=Depends(req_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE accounts SET full_name=%s WHERE id=%s RETURNING id,email,full_name,role", (d.full_name.strip(), u["id"]))
        res = serialize_row(dict(cur.fetchone()))
        conn.commit()
    return res


@app.get("/api/v1/categories", tags=["Catalog"])
def list_cats():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM categories ORDER BY name")
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.get("/api/v1/brands", tags=["Catalog"])
def list_brands():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM brands ORDER BY name")
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.get("/api/v1/products", tags=["Catalog"])
def list_products(request: Request, category_id: Optional[str] = None, brand_id: Optional[str] = None):
    staff = request.state.user and request.state.user["role"] in ("MANAGER", "ADMIN")
    q = "SELECT p.*, COALESCE(SUM(b.stock_qty-b.reserved_qty),0)::int AS available_qty FROM products p LEFT JOIN product_batches b ON b.product_id=p.id WHERE 1=1"
    p: List[Any] = []
    if not staff:
        q += " AND p.status<>'DISCONTINUED'"
    if category_id:
        q += " AND p.category_id=%s"
        p.append(category_id)
    if brand_id:
        q += " AND p.brand_id=%s"
        p.append(brand_id)
    q += " GROUP BY p.id ORDER BY p.created_at DESC"
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(q, p)
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.get("/api/v1/products/{pid}", tags=["Catalog"])
def get_product(pid: str, request: Request):
    staff = request.state.user and request.state.user["role"] in ("MANAGER", "ADMIN")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT p.*, COALESCE(SUM(b.stock_qty-b.reserved_qty),0)::int AS available_qty FROM products p LEFT JOIN product_batches b ON b.product_id=p.id WHERE p.id=%s GROUP BY p.id",
            (pid,),
        )
        r = cur.fetchone()
        if not r or (not staff and r["status"] == "DISCONTINUED"):
            raise HTTPException(404, "Товар не найден")
        return serialize_row(dict(r))


@app.post("/api/v1/products", status_code=201, tags=["Catalog"])
def create_product(d: ProductIn, u=Depends(req_roles({"ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO products (category_id,brand_id,sku,name,description,ingredients,size,shade,price,status) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *",
            (d.category_id, d.brand_id, d.sku, d.name, d.description, d.ingredients, d.size, d.shade, d.price, d.status),
        )
        res = serialize_row(dict(cur.fetchone()))
        conn.commit()
    return res


@app.patch("/api/v1/products/{pid}", tags=["Catalog"])
def patch_product(pid: str, d: ProductPatchIn, u=Depends(req_roles({"ADMIN"}))):
    f = {k: v for k, v in d.model_dump().items() if v is not None}
    if not f:
        raise HTTPException(400, "Нет полей для обновления")
    sc = ", ".join(f"{k}=%s" for k in f)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"UPDATE products SET {sc} WHERE id=%s RETURNING *", (*f.values(), pid))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Товар не найден")
        conn.commit()
        return serialize_row(dict(r))


@app.get("/api/v1/products/{pid}/batches", tags=["Catalog"])
def list_batches(pid: str, u=Depends(req_roles({"MANAGER", "ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT *, (stock_qty-reserved_qty) AS available_qty FROM product_batches WHERE product_id=%s ORDER BY expiry_date", (pid,))
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.post("/api/v1/orders", status_code=201, tags=["Orders"])
def create_order(d: OrderIn, u=Depends(req_roles({"USER"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM products WHERE id=%s", (d.product_id,))
        prod = cur.fetchone()
        if not prod or prod["status"] != "ON_SALE":
            raise HTTPException(409, "Товар недоступен")
        cur.execute("SELECT * FROM product_batches WHERE product_id=%s AND (stock_qty-reserved_qty)>0 ORDER BY expiry_date FOR UPDATE", (d.product_id,))
        batches = cur.fetchall()
        if sum(b["stock_qty"] - b["reserved_qty"] for b in batches) < d.quantity:
            raise HTTPException(409, "Недостаточно товара на складе")
        cur.execute("INSERT INTO orders (account_id,product_id,quantity,unit_price,status) VALUES (%s,%s,%s,%s,'NEW') RETURNING *", (u["id"], prod["id"], d.quantity, prod["price"]))
        order = dict(cur.fetchone())
        rem = d.quantity
        for b in batches:
            if rem <= 0:
                break
            take = min(rem, b["stock_qty"] - b["reserved_qty"])
            cur.execute("UPDATE product_batches SET reserved_qty=reserved_qty+%s WHERE id=%s", (take, b["id"]))
            cur.execute("INSERT INTO order_reservations VALUES (%s,%s,%s)", (order["id"], b["id"], take))
            rem -= take
        tot = Decimal(str(prod["price"])) * d.quantity
        cur.execute("INSERT INTO transactions (order_id,account_id,type,amount,status,comment) VALUES (%s,%s,'CHARGE',%s,'CREATED','Начисление за заказ')", (order["id"], u["id"], tot))
        conn.commit()
    return serialize_row(order)


@app.get("/api/v1/orders", tags=["Orders"])
def list_orders(u=Depends(req_user)):
    with get_conn() as conn, conn.cursor() as cur:
        if u["role"] == "USER":
            cur.execute("SELECT *, (quantity*unit_price) AS total_amount FROM orders WHERE account_id=%s ORDER BY created_at DESC", (u["id"],))
        else:
            cur.execute("SELECT *, (quantity*unit_price) AS total_amount FROM orders ORDER BY created_at DESC")
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.post("/api/v1/orders/{oid}/cancel", tags=["Orders"])
def cancel_order(oid: str, u=Depends(req_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM orders WHERE id=%s FOR UPDATE", (oid,))
        o = cur.fetchone()
        if not o:
            raise HTTPException(404, "Заказ не найден")
        if u["role"] == "USER" and (str(o["account_id"]) != str(u["id"]) or o["status"] != "NEW"):
            raise HTTPException(403, "Нельзя отменить заказ")
        cur.execute("SELECT batch_id,quantity FROM order_reservations WHERE order_id=%s", (oid,))
        for r in cur.fetchall():
            cur.execute("UPDATE product_batches SET reserved_qty=reserved_qty-%s WHERE id=%s", (r["quantity"], r["batch_id"]))
        cur.execute("DELETE FROM order_reservations WHERE order_id=%s", (oid,))
        cur.execute("UPDATE orders SET status='CANCELLED' WHERE id=%s RETURNING *", (oid,))
        res = serialize_row(dict(cur.fetchone()))
        conn.commit()
    return res


@app.post("/api/v1/orders/{oid}/confirm", tags=["Orders"])
def confirm_order(oid: str, u=Depends(req_roles({"ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE orders SET status='CONFIRMED', confirmed_at=now() WHERE id=%s AND status='NEW' RETURNING *", (oid,))
        r = cur.fetchone()
        if not r:
            raise HTTPException(409, "Невозможно подтвердить заказ")
        conn.commit()
        return serialize_row(dict(r))


@app.post("/api/v1/orders/{oid}/issue", tags=["Orders"])
def issue_order(oid: str, u=Depends(req_roles({"ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM orders WHERE id=%s AND status='CONFIRMED' FOR UPDATE", (oid,))
        o = cur.fetchone()
        if not o:
            raise HTTPException(409, "Невозможно выдать заказ")
        cur.execute("SELECT batch_id,quantity FROM order_reservations WHERE order_id=%s", (oid,))
        rows = cur.fetchall()
        inv_num = f"EXP-{int(time.time())}"
        cur.execute("INSERT INTO invoices (number,document_date,type,counterparty,total_amount,status) VALUES (%s,CURRENT_DATE,'EXPENSE','Розничный покупатель',%s,'POSTED') RETURNING id", (inv_num, o["quantity"] * o["unit_price"]))
        inv_id = cur.fetchone()["id"]
        for r in rows:
            cur.execute("UPDATE product_batches SET stock_qty=stock_qty-%s, reserved_qty=reserved_qty-%s WHERE id=%s", (r["quantity"], r["quantity"], r["batch_id"]))
            cur.execute("INSERT INTO invoice_items (invoice_id,batch_id,quantity,unit_price) VALUES (%s,%s,%s,%s) RETURNING id", (inv_id, r["batch_id"], r["quantity"], o["unit_price"]))
            cur.execute("INSERT INTO stock_movements (invoice_item_id,type,quantity) VALUES (%s,'WRITEOFF',%s)", (cur.fetchone()["id"], r["quantity"]))
        cur.execute("UPDATE orders SET status='ISSUED', issued_at=now(), invoice_id=%s WHERE id=%s RETURNING *", (inv_id, oid))
        res = serialize_row(dict(cur.fetchone()))
        conn.commit()
    return res


@app.get("/api/v1/transactions", tags=["Transactions"])
def list_tx(u=Depends(req_user)):
    with get_conn() as conn, conn.cursor() as cur:
        if u["role"] == "USER":
            cur.execute("SELECT * FROM transactions WHERE account_id=%s ORDER BY created_at DESC", (u["id"],))
        else:
            cur.execute("SELECT * FROM transactions ORDER BY created_at DESC")
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.post("/api/v1/orders/{oid}/transactions", status_code=201, tags=["Transactions"])
def create_tx(oid: str, d: TxIn, u=Depends(req_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM orders WHERE id=%s", (oid,))
        o = cur.fetchone()
        if not o:
            raise HTTPException(404, "Заказ не найден")
        if u["role"] == "USER" and str(o["account_id"]) != str(u["id"]):
            raise HTTPException(403, "Чужой заказ")
        cur.execute("INSERT INTO transactions (order_id,account_id,type,amount,status,comment) VALUES (%s,%s,%s,%s,'CREATED',%s) RETURNING *", (oid, o["account_id"], d.type, d.amount, d.comment))
        res = serialize_row(dict(cur.fetchone()))
        conn.commit()
    return res


@app.patch("/api/v1/transactions/{tid}/status", tags=["Transactions"])
def patch_tx(tid: str, d: TxStatusIn, u=Depends(req_roles({"ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE transactions SET status=%s, posted_at=now() WHERE id=%s RETURNING *", (d.status, tid))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Транзакция не найдена")
        conn.commit()
        return serialize_row(dict(r))


@app.get("/api/v1/users", tags=["Users"])
def list_users(u=Depends(req_roles({"ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT id,email,full_name,role,email_confirmed,is_blocked FROM accounts ORDER BY created_at DESC")
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.patch("/api/v1/users/{uid}", tags=["Users"])
def patch_user(uid: str, d: UserPatchIn, u=Depends(req_roles({"ADMIN"}))):
    f = {k: v for k, v in d.model_dump().items() if v is not None}
    sc = ", ".join(f"{k}=%s" for k in f)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"UPDATE accounts SET {sc} WHERE id=%s RETURNING id,email,full_name,role,is_blocked", (*f.values(), uid))
        r = cur.fetchone()
        if not r:
            raise HTTPException(404, "Пользователь не найден")
        conn.commit()
        return serialize_row(dict(r))


@app.get("/api/v1/invoices", tags=["Invoices"])
def list_inv(u=Depends(req_roles({"MANAGER", "ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM invoices ORDER BY document_date DESC")
        return [serialize_row(dict(r)) for r in cur.fetchall()]


@app.post("/api/v1/invoices", status_code=201, tags=["Invoices"])
def create_inv(d: InvIn, u=Depends(req_roles({"MANAGER", "ADMIN"}))):
    tot = sum(Decimal(str(i.unit_price)) * i.quantity for i in d.items)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO invoices (number,document_date,type,counterparty,total_amount,status) VALUES (%s,%s,%s,%s,%s,'DRAFT') RETURNING *", (d.number, d.document_date, d.type, d.counterparty, tot))
        inv = serialize_row(dict(cur.fetchone()))
        for i in d.items:
            cur.execute("INSERT INTO invoice_items (invoice_id,batch_id,quantity,unit_price) VALUES (%s,%s,%s,%s)", (inv["id"], i.batch_id, i.quantity, i.unit_price))
        conn.commit()
    return inv


@app.post("/api/v1/invoices/{iid}/post", tags=["Invoices"])
def post_inv(iid: str, u=Depends(req_roles({"MANAGER", "ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM invoices WHERE id=%s AND status='DRAFT' FOR UPDATE", (iid,))
        inv = cur.fetchone()
        if not inv:
            raise HTTPException(409, "Нельзя провести накладную")
        cur.execute("SELECT * FROM invoice_items WHERE invoice_id=%s", (iid,))
        for it in cur.fetchall():
            op = "+" if inv["type"] == "RECEIPT" else "-"
            mv = "RECEIPT" if inv["type"] == "RECEIPT" else "WRITEOFF"
            cur.execute(f"UPDATE product_batches SET stock_qty=stock_qty{op}%s WHERE id=%s", (it["quantity"], it["batch_id"]))
            cur.execute("INSERT INTO stock_movements (invoice_item_id,type,quantity) VALUES (%s,%s,%s)", (it["id"], mv, it["quantity"]))
        cur.execute("UPDATE invoices SET status='POSTED' WHERE id=%s RETURNING *", (iid,))
        res = serialize_row(dict(cur.fetchone()))
        conn.commit()
    return res


@app.get("/api/v1/reports/stock-movements", tags=["Reports"])
def rep_mov(u=Depends(req_roles({"MANAGER", "ADMIN"}))):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT sm.id,sm.type,sm.quantity,sm.created_at,i.number AS invoice_number,pb.batch_number,p.sku,p.name FROM stock_movements sm JOIN invoice_items ii ON ii.id=sm.invoice_item_id JOIN invoices i ON i.id=ii.invoice_id JOIN product_batches pb ON pb.id=ii.batch_id JOIN products p ON p.id=pb.product_id ORDER BY sm.created_at DESC")
        return [serialize_row(dict(r)) for r in cur.fetchall()]


if __name__ == "__main__":
    with open("openapi.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(app.openapi(), f, allow_unicode=True, sort_keys=False)
print("openapi.yaml успешно создан!")