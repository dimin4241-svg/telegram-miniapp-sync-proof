"""Security and sync primitives for a Telegram listings Mini App."""

from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
import hmac
import time
from typing import Iterable, Mapping
from urllib.parse import parse_qsl


class InvalidTelegramData(ValueError):
    """Raised when Telegram Web App initData cannot be trusted."""


def verify_telegram_init_data(
    init_data: str,
    bot_token: str,
    *,
    now: int | None = None,
    max_age_seconds: int = 900,
) -> dict[str, str]:
    """Verify Telegram Web App initData using Telegram's HMAC procedure.

    Returns parsed fields only after the signature and timestamp pass validation.
    """

    pairs = dict(parse_qsl(init_data, keep_blank_values=True, strict_parsing=True))
    received_hash = pairs.pop("hash", None)
    if not received_hash:
        raise InvalidTelegramData("missing hash")

    auth_date_raw = pairs.get("auth_date")
    if not auth_date_raw:
        raise InvalidTelegramData("missing auth_date")
    try:
        auth_date = int(auth_date_raw)
    except ValueError as exc:
        raise InvalidTelegramData("invalid auth_date") from exc

    current_time = int(time.time()) if now is None else now
    if auth_date > current_time + 30:
        raise InvalidTelegramData("auth_date is in the future")
    if current_time - auth_date > max_age_seconds:
        raise InvalidTelegramData("initData expired")

    data_check_string = "\n".join(f"{key}={pairs[key]}" for key in sorted(pairs))
    secret_key = hmac.new(b"WebAppData", bot_token.encode(), sha256).digest()
    calculated_hash = hmac.new(
        secret_key, data_check_string.encode(), sha256
    ).hexdigest()
    if not hmac.compare_digest(calculated_hash, received_hash):
        raise InvalidTelegramData("signature mismatch")

    return pairs


@dataclass(frozen=True, slots=True)
class ListingEvent:
    """A versioned change emitted by either the site or Telegram."""

    event_id: str
    listing_id: str
    version: int
    source: str
    title: str = ""
    price: int = 0
    deleted: bool = False


class ListingStore:
    """In-memory reference store with idempotent, version-aware updates."""

    def __init__(self) -> None:
        self._listings: dict[str, ListingEvent] = {}
        self._processed_events: set[str] = set()

    def apply(self, event: ListingEvent) -> str:
        if event.event_id in self._processed_events:
            return "duplicate"

        current = self._listings.get(event.listing_id)
        if current is not None and event.version <= current.version:
            self._processed_events.add(event.event_id)
            return "stale"

        if event.source not in {"site", "telegram"}:
            raise ValueError("source must be 'site' or 'telegram'")
        if event.version < 1:
            raise ValueError("version must be positive")
        if not event.deleted and not event.title.strip():
            raise ValueError("active listing requires a title")

        self._listings[event.listing_id] = replace(event, title=event.title.strip())
        self._processed_events.add(event.event_id)
        return "applied"

    def apply_batch(self, events: Iterable[ListingEvent]) -> Mapping[str, str]:
        return {event.event_id: self.apply(event) for event in events}

    def get(self, listing_id: str) -> ListingEvent | None:
        return self._listings.get(listing_id)

    def visible(self) -> list[ListingEvent]:
        return sorted(
            (item for item in self._listings.values() if not item.deleted),
            key=lambda item: item.listing_id,
        )

