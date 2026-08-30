from hashlib import sha256
import hmac
import unittest
from urllib.parse import urlencode

from miniapp_kernel import (
    InvalidTelegramData,
    ListingEvent,
    ListingStore,
    verify_telegram_init_data,
)


def signed_init_data(fields: dict[str, str], token: str) -> str:
    check = "\n".join(f"{key}={fields[key]}" for key in sorted(fields))
    secret = hmac.new(b"WebAppData", token.encode(), sha256).digest()
    signature = hmac.new(secret, check.encode(), sha256).hexdigest()
    return urlencode({**fields, "hash": signature})


class TelegramAuthTests(unittest.TestCase):
    def test_accepts_valid_recent_payload(self) -> None:
        token = "123456:TEST_TOKEN"
        payload = signed_init_data(
            {"auth_date": "1000", "query_id": "AAE", "user": '{"id":42}'},
            token,
        )
        parsed = verify_telegram_init_data(payload, token, now=1050)
        self.assertEqual(parsed["query_id"], "AAE")

    def test_rejects_tampering(self) -> None:
        token = "123456:TEST_TOKEN"
        payload = signed_init_data(
            {"auth_date": "1000", "query_id": "AAE", "user": '{"id":42}'},
            token,
        ).replace("AAE", "ATTACKER")
        with self.assertRaisesRegex(InvalidTelegramData, "signature mismatch"):
            verify_telegram_init_data(payload, token, now=1050)

    def test_rejects_expired_payload(self) -> None:
        token = "123456:TEST_TOKEN"
        payload = signed_init_data({"auth_date": "1000", "query_id": "AAE"}, token)
        with self.assertRaisesRegex(InvalidTelegramData, "expired"):
            verify_telegram_init_data(payload, token, now=2000, max_age_seconds=900)


class ListingSyncTests(unittest.TestCase):
    def test_site_and_telegram_share_one_listing_id(self) -> None:
        store = ListingStore()
        created = ListingEvent("site-1", "listing-42", 1, "site", "Велосипед", 30000)
        changed = ListingEvent(
            "tg-2", "listing-42", 2, "telegram", "Велосипед", 28000
        )

        self.assertEqual(store.apply(created), "applied")
        self.assertEqual(store.apply(changed), "applied")
        self.assertEqual(len(store.visible()), 1)
        self.assertEqual(store.get("listing-42").price, 28000)

    def test_duplicate_and_stale_events_do_not_roll_data_back(self) -> None:
        store = ListingStore()
        fresh = ListingEvent("event-2", "listing-42", 2, "site", "Новая версия", 200)
        stale = ListingEvent("event-1", "listing-42", 1, "telegram", "Старая версия", 100)

        self.assertEqual(store.apply(fresh), "applied")
        self.assertEqual(store.apply(fresh), "duplicate")
        self.assertEqual(store.apply(stale), "stale")
        self.assertEqual(store.get("listing-42").title, "Новая версия")

    def test_tombstone_hides_deleted_listing(self) -> None:
        store = ListingStore()
        store.apply(ListingEvent("e1", "listing-42", 1, "site", "Объявление", 100))
        result = store.apply(
            ListingEvent("e2", "listing-42", 2, "telegram", deleted=True)
        )

        self.assertEqual(result, "applied")
        self.assertEqual(store.visible(), [])
        self.assertTrue(store.get("listing-42").deleted)


if __name__ == "__main__":
    unittest.main()

