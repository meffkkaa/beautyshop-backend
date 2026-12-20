import os
import uuid
import pytest
from fastapi.testclient import TestClient

from main import app
from app.middleware import reset_rate_limiter

@pytest.fixture(autouse=True)
def clean_limits():
    reset_rate_limiter()
    os.environ["RATE_LIMIT_MAX_REQUESTS"] = "500"
    yield
    reset_rate_limiter()

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c

def login_as(client: TestClient, email: str, password: str = "User12345!") -> str:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["data"]["accessToken"]

def test_01_list_categories(client: TestClient):
    res = client.get("/api/v1/categories")
    assert res.status_code == 200
    assert len(res.json()["data"]) >= 2

def test_02_list_brands(client: TestClient):
    res = client.get("/api/v1/brands")
    assert res.status_code == 200
    assert len(res.json()["data"]) >= 1

def test_03_list_public_products_hides_discontinued(client: TestClient):
    res = client.get("/api/v1/products")
    assert res.status_code == 200
    for item in res.json()["data"]:
        assert item["status"] != "DISCONTINUED"

def test_04_get_product_by_id(client: TestClient):
    res = client.get("/api/v1/products/00000000-0000-4000-8000-000000000101")
    assert res.status_code == 200
    assert res.json()["data"]["sku"] == "CREAM-001"

def test_05_register_and_duplicate_email_conflict(client: TestClient):
    unique_email = f"test_{uuid.uuid4().hex[:8]}@beautyshop.example"
    payload = {"email": unique_email, "password": "User12345!", "fullName": "Тестовый Покупатель"}
    r1 = client.post("/api/v1/auth/register", json=payload)
    assert r1.status_code == 201
    r2 = client.post("/api/v1/auth/register", json=payload)
    assert r2.status_code == 409
    assert r2.json()["error"]["code"] == "EMAIL_ALREADY_EXISTS"

def test_06_login_invalid_credentials_and_unconfirmed_email(client: TestClient):
    r_bad = client.post("/api/v1/auth/login", json={"email": "user@beautyshop.example", "password": "WrongPassword1!"})
    assert r_bad.status_code == 401
    assert r_bad.json()["error"]["code"] == "INVALID_CREDENTIALS"

    r_unconf = client.post("/api/v1/auth/login", json={"email": "new@beautyshop.example", "password": "User12345!"})
    assert r_unconf.status_code == 403
    assert r_unconf.json()["error"]["code"] == "EMAIL_NOT_CONFIRMED"

def test_07_rbac_middleware_unauthorized_401(client: TestClient):
    res = client.get("/api/v1/users")
    assert res.status_code == 401
    assert res.json()["error"]["code"] == "UNAUTHORIZED"

def test_08_rbac_middleware_forbidden_403(client: TestClient):
    user_token = login_as(client, "user@beautyshop.example")
    res = client.get("/api/v1/users", headers={"Authorization": f"Bearer {user_token}"})
    assert res.status_code == 403
    assert res.json()["error"]["code"] == "FORBIDDEN"

def test_09_rbac_middleware_already_authenticated_403(client: TestClient):
    user_token = login_as(client, "user@beautyshop.example")
    res = client.post(
        "/api/v1/auth/login",
        headers={"Authorization": f"Bearer {user_token}"},
        json={"email": "admin@beautyshop.example", "password": "User12345!"},
    )
    assert res.status_code == 403
    assert res.json()["error"]["code"] == "ALREADY_AUTHENTICATED"

def test_10_rate_limiter_middleware_429(client: TestClient):
    reset_rate_limiter()
    os.environ["RATE_LIMIT_MAX_REQUESTS"] = "3"
    for _ in range(3):
        assert client.get("/api/v1/categories").status_code == 200
    blocked = client.get("/api/v1/categories")
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "TOO_MANY_REQUESTS"

def test_11_get_my_account(client: TestClient):
    user_token = login_as(client, "user@beautyshop.example")
    res = client.get("/api/v1/account", headers={"Authorization": f"Bearer {user_token}"})
    assert res.status_code == 200
    assert res.json()["data"]["email"] == "user@beautyshop.example"

def test_12_admin_list_and_get_users(client: TestClient):
    admin_token = login_as(client, "admin@beautyshop.example")
    headers = {"Authorization": f"Bearer {admin_token}"}
    res = client.get("/api/v1/users", headers=headers)
    assert res.status_code == 200
    assert len(res.json()["data"]) >= 4

def test_13_admin_create_and_update_product(client: TestClient):
    admin_token = login_as(client, "admin@beautyshop.example")
    headers = {"Authorization": f"Bearer {admin_token}"}
    sku = f"TEST-{uuid.uuid4().hex[:6].upper()}"
    res_create = client.post(
        "/api/v1/products",
        headers=headers,
        json={
            "sku": sku,
            "name": "Тестовый тоник",
            "categoryId": "00000000-0000-4000-8000-000000000501",
            "brandId": "00000000-0000-4000-8000-000000000601",
            "size": "150 мл",
            "price": "15.50",
        },
    )
    assert res_create.status_code == 201
    prod_id = res_create.json()["data"]["id"]
    res_upd = client.patch(f"/api/v1/products/{prod_id}", headers=headers, json={"price": "16.00"})
    assert res_upd.status_code == 200
    assert res_upd.json()["data"]["price"] == "16.00"

def test_14_manager_view_product_batches_and_invoices(client: TestClient):
    mgr_token = login_as(client, "manager@beautyshop.example")
    headers = {"Authorization": f"Bearer {mgr_token}"}
    r_batches = client.get("/api/v1/products/00000000-0000-4000-8000-000000000101/batches", headers=headers)
    assert r_batches.status_code == 200
    assert len(r_batches.json()["data"]) >= 2

    r_inv = client.get("/api/v1/invoices", headers=headers)
    assert r_inv.status_code == 200
    assert len(r_inv.json()["data"]) >= 1

def test_15_create_invoice_and_stock_movements_report(client: TestClient):
    mgr_token = login_as(client, "manager@beautyshop.example")
    headers = {"Authorization": f"Bearer {mgr_token}"}
    inv_num = f"REC-{uuid.uuid4().hex[:6].upper()}"
    res_inv = client.post(
        "/api/v1/invoices",
        headers=headers,
        json={
            "number": inv_num,
            "documentDate": "2026-12-20",
            "type": "RECEIPT",
            "counterparty": "ООО «ТестПоставка»",
            "items": [
                {
                    "productId": "00000000-0000-4000-8000-000000000101",
                    "batchNumber": "B-2027-01",
                    "expiryDate": "2027-12-01",
                    "quantity": 10,
                    "unitPrice": "19.90",
                }
            ],
        },
    )
    assert res_inv.status_code == 201

    res_rep = client.get("/api/v1/reports/stock-movements?dateFrom=2026-01-01&dateTo=2026-12-31", headers=headers)
    assert res_rep.status_code == 200
    assert len(res_rep.json()["data"]) >= 3

def test_16_full_order_payment_confirm_issue_flow(client: TestClient):
    user_token = login_as(client, "user@beautyshop.example")
    admin_token = login_as(client, "admin@beautyshop.example")
    user_headers = {"Authorization": f"Bearer {user_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    res_order = client.post(
        "/api/v1/orders",
        headers=user_headers,
        json={"productId": "00000000-0000-4000-8000-000000000101", "quantity": 1},
    )
    assert res_order.status_code == 201, res_order.text
    order_id = res_order.json()["data"]["id"]

    res_tx = client.post(
        f"/api/v1/orders/{order_id}/transactions",
        headers=admin_headers,
        json={"type": "PAYMENT", "amount": "19.90", "comment": "Полная оплата"},
    )
    assert res_tx.status_code == 201
    tx_id = res_tx.json()["data"]["id"]

    assert client.patch(f"/api/v1/transactions/{tx_id}/status", headers=admin_headers, json={"status": "POSTED"}).status_code == 200
    assert client.post(f"/api/v1/orders/{order_id}/confirm", headers=admin_headers).status_code == 200
    res_issue = client.post(f"/api/v1/orders/{order_id}/issue", headers=admin_headers)
    assert res_issue.status_code == 200
    assert res_issue.json()["data"]["status"] == "ISSUED"
def test_17_user_list_and_get_order_details(client: TestClient):
    user_token = login_as(client, "user@beautyshop.example")
    user_headers = {"Authorization": f"Bearer {user_token}"}

    res_orders = client.get("/api/v1/orders", headers=user_headers)
    assert res_orders.status_code == 200
    orders = res_orders.json()["data"]
    assert len(orders) >= 1

    order_id = orders[0]["id"]
    res_detail = client.get(f"/api/v1/orders/{order_id}", headers=user_headers)
    assert res_detail.status_code == 200
    assert res_detail.json()["data"]["id"] == order_id



def test_18_product_not_found_404(client: TestClient):
    res = client.get("/api/v1/products/00000000-0000-4000-8000-000000009999")
    assert res.status_code == 404
    assert res.json()["error"]["code"] == "NOT_FOUND"
