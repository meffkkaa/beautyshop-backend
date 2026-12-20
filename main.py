from __future__ import annotations

from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, Request
from fastapi.security import HTTPBearer
from fastapi.exceptions import RequestValidationError
import yaml

from app.db import pool
from app.errors import ApiError, api_error_handler, error_response, validation_error_handler
from app.middleware import AuthAndRbacMiddleware, RateLimitMiddleware
from app.routers_auth_catalog import router as auth_catalog_router
from app.routers_finance_warehouse import router as finance_warehouse_router
from app.routers_orders import router as orders_router


def export_openapi_yaml(application: FastAPI) -> None:
    schema = application.openapi()
    with open("openapi.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(schema, f, allow_unicode=True, sort_keys=False)
    print("openapi.yaml успешно создан!")


def init_db_if_needed() -> None:
    from app.db import get_conn
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('public.accounts') AS tbl")
            if cur.fetchone()["tbl"] is None:
                for sql_file in ("database/02_schema.sql", "database/03_data.sql"):
                    with open(sql_file, "r", encoding="utf-8") as sf:
                        cur.execute(sf.read())
                conn.commit()
                print("База данных успешно инициализирована!")

@asynccontextmanager
async def lifespan(application: FastAPI):
    pool.open()
    init_db_if_needed()
    export_openapi_yaml(application)
    yield
    pool.close()


bearer_scheme = HTTPBearer(auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)
app = FastAPI(
    dependencies=[Depends(bearer_scheme)],
    title="BeautyShop API",
    version="1.0.0",
    description="Информационная система магазина косметики BeautyShop",
    lifespan=lifespan,
)

app.add_middleware(AuthAndRbacMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_exception_handler(ApiError, api_error_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)


@app.exception_handler(404)
async def not_found_handler(_: Request, __):
    return error_response(404, "NOT_FOUND", "Ресурс не найден")


app.include_router(auth_catalog_router)
app.include_router(orders_router)
app.include_router(finance_warehouse_router)
