from datetime import date
from decimal import Decimal, InvalidOperation
import re
from typing import Literal, Optional
from uuid import UUID
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def validate_money_str(value: str, allow_zero: bool = True) -> str:
    if not isinstance(value, str) or not re.match(r"^\d+\.\d{2}$", value):
        raise ValueError("Сумма должна быть десятичной строкой с двумя знаками после запятой")
    try:
        dec = Decimal(value)
    except InvalidOperation:
        raise ValueError("Некорректное денежное значение")
    if allow_zero and dec < Decimal("0.00"):
        raise ValueError("Значение не может быть отрицательным")
    if not allow_zero and dec <= Decimal("0.00"):
        raise ValueError("Значение должно быть больше 0")
    return value


def validate_password_rules(password: str) -> str:
    if len(password) < 8 or len(password) > 128:
        raise ValueError("Длина пароля должна быть от 8 до 128 символов")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Пароль не должен превышать 72 байта UTF-8")
    if not re.search(r"[A-Za-zА-Яа-яЁё]", password) or not re.search(r"\d", password):
        raise ValueError("Пароль должен содержать минимум одну букву и одну цифру")
    return password


class RegisterRequest(StrictModel):
    email: EmailStr = Field(..., max_length=320)
    password: str
    fullName: str = Field(..., min_length=1, max_length=200)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_rules(v)

    @field_validator("fullName")
    @classmethod
    def check_name(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("ФИО не может быть пустым")
        return v.strip()


class ConfirmEmailRequest(StrictModel):
    email: EmailStr = Field(..., max_length=320)
    code: str = Field(..., pattern=r"^\d{6}$")


class LoginRequest(StrictModel):
    email: EmailStr = Field(..., max_length=320)
    password: str = Field(..., min_length=1, max_length=128)


class PasswordResetRequestBody(StrictModel):
    email: EmailStr = Field(..., max_length=320)


class PasswordResetConfirmBody(StrictModel):
    email: EmailStr = Field(..., max_length=320)
    code: str = Field(..., pattern=r"^\d{6}$")
    newPassword: str

    @field_validator("newPassword")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_rules(v)


class ProductCreateRequest(StrictModel):
    sku: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=200)
    categoryId: UUID
    brandId: UUID
    description: str = ""
    ingredients: str = ""
    size: str = Field(..., min_length=1, max_length=64)
    shade: Optional[str] = Field(default=None, max_length=100)
    price: str

    @field_validator("price")
    @classmethod
    def check_price(cls, v: str) -> str:
        return validate_money_str(v, allow_zero=True)


class ProductUpdateRequest(StrictModel):
    sku: Optional[str] = Field(default=None, min_length=1, max_length=64)
    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    categoryId: Optional[UUID] = None
    brandId: Optional[UUID] = None
    description: Optional[str] = None
    ingredients: Optional[str] = None
    size: Optional[str] = Field(default=None, min_length=1, max_length=64)
    shade: Optional[str] = Field(default=None, max_length=100)
    price: Optional[str] = None

    @field_validator("price")
    @classmethod
    def check_price(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            return validate_money_str(v, allow_zero=True)
        return v


class ProductStatusUpdateRequest(StrictModel):
    status: Literal["ON_SALE", "PAUSED", "DISCONTINUED"]


class OrderCreateRequest(StrictModel):
    productId: UUID
    quantity: int = Field(..., gt=0)


class OrderUpdateRequest(StrictModel):
    quantity: int = Field(..., gt=0)


class OrderReturnRequest(StrictModel):
    accepted: bool


class TransactionCreateRequest(StrictModel):
    type: Literal["PAYMENT", "REFUND"]
    amount: str
    comment: Optional[str] = None

    @field_validator("amount")
    @classmethod
    def check_amount(cls, v: str) -> str:
        return validate_money_str(v, allow_zero=False)


class TransactionStatusUpdateRequest(StrictModel):
    status: Literal["POSTED", "CANCELLED"]


class UserUpdateRequest(StrictModel):
    fullName: Optional[str] = Field(default=None, min_length=1, max_length=200)
    isBlocked: Optional[bool] = None


class InvoiceItemInput(StrictModel):
    productId: UUID
    batchNumber: str = Field(..., min_length=1, max_length=64)
    expiryDate: Optional[date] = None
    quantity: int = Field(..., gt=0)
    unitPrice: str

    @field_validator("unitPrice")
    @classmethod
    def check_price(cls, v: str) -> str:
        return validate_money_str(v, allow_zero=True)


class InvoiceCreateRequest(StrictModel):
    number: str = Field(..., min_length=1, max_length=64)
    documentDate: date
    type: Literal["RECEIPT", "EXPENSE"]
    counterparty: str = Field(..., min_length=1, max_length=200)
    items: list[InvoiceItemInput] = Field(..., min_length=1)
    orderIds: Optional[list[UUID]] = None
