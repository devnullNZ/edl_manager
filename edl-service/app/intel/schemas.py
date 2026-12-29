"""Request schemas. Secrets are write-only; validation errors never echo submitted values."""
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .adapters import adapter_for
from .fetch import FetchError, check_url
from .validation import DEFAULT_MIN_PREFIX_V4, DEFAULT_MIN_PREFIX_V6

NAME = r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$"
LIST_NAME = r"^[A-Za-z0-9_-]{1,64}$"
_TOKEN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_VALUE = re.compile(r"^[\t\x20-\x7e]{0,4096}$")
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer"}


def _header(name: str, value: str = "") -> None:
    if not _TOKEN.match(name) or name.lower() in _FORBIDDEN_HEADERS:
        raise ValueError(f"header name not allowed: {name[:64]!r}")
    if not _VALUE.match(value):
        raise ValueError(f"header {name}: the value must be printable ASCII on one line")


class SourceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=NAME)
    description: str = Field("", max_length=1000)
    source_type: Literal["http"] = "http"
    feed_url: str = Field(min_length=8, max_length=2000)
    feed_format: Literal["txt", "csv", "json"]
    format_config: dict[str, str | int | bool] = Field(default_factory=dict)
    http_method: Literal["GET"] = "GET"
    enabled: bool = True
    refresh_interval_seconds: int = Field(3600, ge=60, le=30 * 86400)
    auth_type: Literal["none", "basic", "bearer", "header"] = "none"
    auth_username: str = Field("", max_length=256)
    auth_header_name: str = Field("", max_length=64)
    auth_secret: str | None = Field(None, max_length=4096, repr=False, description="write-only; omit to keep")
    headers: dict[str, str] | None = Field(None, repr=False, description="write-only; omit to keep, {} to remove")
    verify_tls: bool = True
    allow_http: bool = False
    allow_private: bool = False
    connect_timeout: float = Field(10.0, ge=1, le=120)
    read_timeout: float = Field(60.0, ge=1, le=600)
    max_response_bytes: int = Field(20 * 1024 * 1024, ge=1024, le=200 * 1024 * 1024)
    min_indicators: int | None = Field(None, ge=0, le=5_000_000)
    max_indicators: int | None = Field(None, ge=1, le=5_000_000)
    max_change_percent: float | None = Field(
        None, ge=0, le=1_000_000, description="per source; null = change protection DISABLED")
    min_prefix_v4: int = Field(DEFAULT_MIN_PREFIX_V4, ge=0, le=32, description="0 = no limit")
    min_prefix_v6: int = Field(DEFAULT_MIN_PREFIX_V6, ge=0, le=128, description="0 = no limit")
    allow_empty: bool = False
    list_ids: list[int] = Field(default_factory=list, max_length=1000)

    @field_validator("auth_secret")
    @classmethod
    def _secret(cls, v):
        if v and not _VALUE.match(v):
            raise ValueError("must be printable ASCII on one line")
        return v

    @model_validator(mode="after")
    def _consistent(self):
        adapter_for(self.feed_format, self.format_config)
        try:
            check_url(self.feed_url, self.allow_http)
        except FetchError as exc:
            raise ValueError(str(exc)) from None
        if self.min_indicators is not None and self.max_indicators is not None \
                and self.min_indicators > self.max_indicators:
            raise ValueError("minimum indicator count exceeds the maximum")
        if self.auth_type == "basic" and (not self.auth_username or ":" in self.auth_username):
            raise ValueError("basic authentication needs a username (without ':')")
        if self.auth_type == "header":
            _header(self.auth_header_name)
        if self.headers is not None:
            if len(self.headers) > 20:
                raise ValueError("at most 20 custom headers")
            for name, value in self.headers.items():
                _header(name, value)
        return self


class ListIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=LIST_NAME)
    description: str = Field("", max_length=1000)
    category: str = Field("", max_length=64)
    address_family: Literal["ipv4", "ipv6"]
    enabled: bool = True
    source_ids: list[int] = Field(default_factory=list, max_length=1000)


class ListPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str | None = Field(None, max_length=1000)
    category: str | None = Field(None, max_length=64)
    enabled: bool | None = None
    source_ids: list[int] | None = Field(None, max_length=1000)


def messages(exc: ValidationError) -> list[str]:
    """Readable errors built from location and message only (never the submitted input)."""
    return [(".".join(str(p) for p in e["loc"]) + ": " if e["loc"] else "")
            + e["msg"].removeprefix("Value error, ") for e in exc.errors(include_input=False, include_url=False)]
