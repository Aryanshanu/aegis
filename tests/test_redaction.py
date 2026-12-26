import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel import redact  # noqa: E402
from sentinel.invariants import mask_email  # noqa: E402


class TestKeyedRedaction(unittest.TestCase):
    def tearDown(self) -> None:
        redact._REDACTION_KEY = None

    def test_fingerprint_is_not_a_plain_sha256_so_guessing_fails(self) -> None:
        redact.configure_redaction_key(b"k" * 32)
        entry = redact.redact_value("alice@example.com")
        plain = hashlib.sha256(b"alice@example.com").hexdigest()[:12]
        self.assertNotIn("sha256_12", entry)
        self.assertNotEqual(entry["hmac_12"], plain)

    def test_same_key_is_stable_different_key_differs(self) -> None:
        redact.configure_redaction_key(b"a" * 32)
        a1 = redact.keyed_fingerprint("x")
        self.assertEqual(a1, redact.keyed_fingerprint("x"))
        redact.configure_redaction_key(b"b" * 32)
        self.assertNotEqual(a1, redact.keyed_fingerprint("x"))

    def test_key_file_is_persisted_and_reused(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            k1 = redact.load_or_create_redaction_key(Path(d))
            k2 = redact.load_or_create_redaction_key(Path(d))
            self.assertEqual(k1, k2)
            self.assertEqual(len(k1), 32)

    def test_mask_email(self) -> None:
        self.assertEqual(mask_email("collector@example.com"), "c***@example.com")
        self.assertEqual(mask_email("garbage"), "***")


if __name__ == "__main__":
    unittest.main()
