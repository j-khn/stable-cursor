import base64
import hashlib
import hmac
import json
import unittest

from stable_cursor import CursorCodec, CursorError


class CursorCodecTests(unittest.TestCase):
    _secret = b"k" * 32

    def setUp(self):
        self.codec = CursorCodec(self._secret)

    def _signed_token(self, payload):
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        body = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        digest = hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).digest()
        signature = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        return f"{body}.{signature}"

    def test_round_trip_preserves_order_tuple_and_scope(self):
        token = self.codec.encode(
            scope="orders:tenant=7:status=open:sort=created,id",
            after=["2026-03-01T10:00:00Z", 4812],
            snapshot="high-water-9000",
            now=1000,
            ttl_seconds=120,
        )
        cursor = self.codec.decode(
            token, scope="orders:tenant=7:status=open:sort=created,id", now=1050
        )
        self.assertEqual(cursor.after, ("2026-03-01T10:00:00Z", 4812))
        self.assertEqual(cursor.snapshot, "high-water-9000")

    def test_integer_snapshot_round_trip(self):
        token = self.codec.encode(
            scope="orders:tenant=7", after=[1000, 10], snapshot=9000, now=1000, ttl_seconds=120
        )
        cursor = self.codec.decode(token, scope="orders:tenant=7", now=1050)
        self.assertEqual(cursor.snapshot, 9000)
        self.assertIs(type(cursor.snapshot), int)

    def test_version_must_be_an_integer_not_a_boolean_or_float(self):
        for version in (True, 1.0, "1"):
            with self.subTest(version=version):
                token = self._signed_token({
                    "v": version,
                    "scope": "orders",
                    "after": [1],
                    "snapshot": None,
                    "iat": 1000,
                    "exp": 1030,
                })
                with self.assertRaisesRegex(CursorError, "unsupported cursor version"):
                    self.codec.decode(token, scope="orders", now=1001)

    def test_string_position_must_be_wrapped_as_one_sort_key(self):
        with self.assertRaisesRegex(ValueError, "non-empty position"):
            self.codec.encode(scope="orders", after="abc", now=1000, ttl_seconds=30)

        token = self.codec.encode(scope="orders", after=["abc"], now=1000, ttl_seconds=30)
        cursor = self.codec.decode(token, scope="orders", now=1001)
        self.assertEqual(cursor.after, ("abc",))

    def test_scope_tampering_and_expiry_are_rejected(self):
        token = self.codec.encode(scope="orders:tenant=7", after=[3, 9], now=100, ttl_seconds=10)
        with self.assertRaises(CursorError):
            self.codec.decode(token, scope="orders:tenant=8", now=101)
        changed = token[:-1] + ("A" if token[-1] != "A" else "B")
        with self.assertRaises(CursorError):
            self.codec.decode(changed, scope="orders:tenant=7", now=101)
        with self.assertRaises(CursorError):
            self.codec.decode(token, scope="orders:tenant=7", now=110)

    def test_decode_requires_a_non_empty_string_scope(self):
        token = self.codec.encode(scope="orders", after=[1], now=1000, ttl_seconds=30)
        for scope in ("", None, 1, True):
            with self.subTest(scope=scope):
                with self.assertRaisesRegex(CursorError, "scope must be a non-empty string"):
                    self.codec.decode(token, scope=scope, now=1001)

    def test_decode_rejects_signed_payloads_with_invalid_scopes(self):
        base = {"v": 1, "after": [1], "snapshot": None, "iat": 1000, "exp": 1030}
        for scope in ("", None, 1, True):
            with self.subTest(scope=scope):
                token = self._signed_token({**base, "scope": scope})
                with self.assertRaisesRegex(CursorError, "cursor scope is invalid"):
                    self.codec.decode(token, scope="orders", now=1001)

    def test_invalid_secret_ttl_and_position_are_rejected(self):
        with self.assertRaises(ValueError):
            CursorCodec(b"short")
        with self.assertRaises(ValueError):
            self.codec.encode(scope="x", after=[float("nan")], now=1, ttl_seconds=5)
        with self.assertRaises(ValueError):
            self.codec.encode(scope="x", after=[1], now=1, ttl_seconds=0)
        with self.assertRaises(ValueError):
            self.codec.encode(scope="x", after=[1], snapshot=True, now=1, ttl_seconds=5)

    def test_encode_rejects_non_scalar_positions_that_decode_would_reject(self):
        # Without this check, encode would mint tokens that decode() then refuses.
        for name, after in {"nested list": [[1]], "object": [{"id": 1}]}.items():
            with self.subTest(position=name):
                with self.assertRaisesRegex(ValueError, "JSON scalar"):
                    self.codec.encode(scope="orders", after=after, now=1000, ttl_seconds=30)

    def test_encode_rejects_token_that_decode_would_reject_for_size(self):
        with self.assertRaisesRegex(ValueError, "cursor is too large"):
            self.codec.encode(
                scope="orders", after=["x" * 7000], now=1000, ttl_seconds=30
            )

    def test_decode_rejects_signed_payloads_with_invalid_positions(self):
        # A valid signature only proves the token came from this key; the
        # decoder must still reject positions that cannot be bound to SQL.
        base = {"v": 1, "scope": "orders", "snapshot": None, "iat": 1000, "exp": 1030}
        for name, after in {
            "nested list": [[1]],
            "object": [{"id": 1}],
            "empty position": [],
            "nan": [float("nan")],
            "infinity": [float("inf")],
        }.items():
            with self.subTest(position=name):
                token = self._signed_token({**base, "after": after})
                with self.assertRaises(CursorError):
                    self.codec.decode(token, scope="orders", now=1001)

    def test_decode_rejects_deeply_nested_signed_payload_as_cursor_error(self):
        # Nesting fits the 8,192-character token limit, but json's recursion
        # limit is about 1,000 levels on Python 3.10 and 3.11. Hand-built JSON
        # avoids json.dumps hitting the same limit inside the test itself.
        depth = 2000
        nested = "[" * depth + "]" * depth
        raw = '{"after":' + nested + ',"exp":1030,"iat":1000,"scope":"orders","snapshot":null,"v":1}'
        body = base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")
        digest = hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).digest()
        signature = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        token = f"{body}.{signature}"
        self.assertLessEqual(len(token), 8192)
        with self.assertRaises(CursorError):
            self.codec.decode(token, scope="orders", now=1001)

    def test_decode_rejects_signed_payloads_with_invalid_snapshots(self):
        # Snapshots are bound into later SQL predicates, so a validly signed
        # token must still be rejected when the snapshot is not a string or int.
        base = {"v": 1, "scope": "orders", "after": [1], "iat": 1000, "exp": 1030}
        for name, snapshot in {
            "float": 1.5,
            "boolean": True,
            "list": [1],
            "object": {"id": 1},
        }.items():
            with self.subTest(snapshot=name):
                token = self._signed_token({**base, "snapshot": snapshot})
                with self.assertRaisesRegex(CursorError, "snapshot must be a string or integer"):
                    self.codec.decode(token, scope="orders", now=1001)

    def test_decode_rejects_signed_payloads_with_non_integer_timestamps(self):
        # Expiry decides whether a validly signed cursor is still honored, so
        # booleans, floats, strings, and missing clock fields must fail closed.
        base = {"v": 1, "scope": "orders", "after": [1], "snapshot": None}
        for name, timestamps in {
            "boolean issued_at": {"iat": True, "exp": 1030},
            "float issued_at": {"iat": 1000.0, "exp": 1030},
            "string expires_at": {"iat": 1000, "exp": "1030"},
            "missing expires_at": {"iat": 1000},
        }.items():
            with self.subTest(timestamps=name):
                token = self._signed_token({**base, **timestamps})
                with self.assertRaisesRegex(CursorError, "cursor timestamps are invalid"):
                    self.codec.decode(token, scope="orders", now=1001)

    def test_decode_rejects_signed_payloads_with_non_list_positions(self):
        base = {"v": 1, "scope": "orders", "snapshot": None, "iat": 1000, "exp": 1030}
        for name, after in {
            "null": None,
            "scalar": 5,
            "string": "abc",
            "object": {"id": 1},
        }.items():
            with self.subTest(position=name):
                token = self._signed_token({**base, "after": after})
                with self.assertRaisesRegex(CursorError, "cursor position is invalid"):
                    self.codec.decode(token, scope="orders", now=1001)

    def test_decode_rejects_oversized_token_before_parsing(self):
        with self.assertRaisesRegex(CursorError, "cursor is too large"):
            self.codec.decode("a" * 8193, scope="orders", now=1001)

    def test_expiry_window_accepts_issue_instant_and_rejects_expiry_instant(self):
        token = self.codec.encode(scope="orders", after=[1], now=1000, ttl_seconds=30)
        self.assertEqual(self.codec.decode(token, scope="orders", now=1000).expires_at, 1030)
        self.codec.decode(token, scope="orders", now=1029)
        with self.assertRaisesRegex(CursorError, "expired or was issued in the future"):
            self.codec.decode(token, scope="orders", now=1030)

    def test_token_issued_after_current_time_is_rejected(self):
        token = self.codec.encode(scope="orders", after=[1], now=1000, ttl_seconds=30)
        with self.assertRaisesRegex(CursorError, "expired or was issued in the future"):
            self.codec.decode(token, scope="orders", now=999)

    def test_decode_requires_integer_clock_and_string_token(self):
        token = self.codec.encode(scope="orders", after=[1], now=1000, ttl_seconds=30)
        for now in (True, 1000.0, "1000"):
            with self.subTest(now=now):
                with self.assertRaisesRegex(CursorError, "integer current time"):
                    self.codec.decode(token, scope="orders", now=now)
        with self.assertRaisesRegex(CursorError, "integer current time"):
            self.codec.decode(b"not-a-string", scope="orders", now=1000)


if __name__ == "__main__":
    unittest.main()
