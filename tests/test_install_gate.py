import unittest
from unittest.mock import Mock, patch
from install_gate import authorize_and_confirm, confirm_number, ConfirmationError

# Synthetic test identity only, never a real user's number.
TEST_NUMBER = "12345678"


class GateTest(unittest.TestCase):
    def test_match(self):
        confirm_number(TEST_NUMBER, lambda _: TEST_NUMBER)

    def test_mismatch(self):
        with self.assertRaisesRegex(ConfirmationError, "DENIED"):
            confirm_number(TEST_NUMBER, lambda _: "87654321")

    def test_invalid(self):
        for val in ("", "1234567", "+97412345678", "１２３４５６７８", "12345678 "):
            with self.subTest(val=val), self.assertRaisesRegex(ConfirmationError, "DENIED"):
                confirm_number(TEST_NUMBER, lambda _: val)

    def test_missing_config(self):
        prompt = Mock()
        with self.assertRaisesRegex(ConfirmationError, "CONFIG_REQUIRED"):
            authorize_and_confirm(lambda: {}, prompt)
        prompt.assert_not_called()

    def test_failed_private_auth(self):
        prompt = Mock()
        reader = Mock(side_effect=PermissionError("private test value"))
        with self.assertRaisesRegex(ConfirmationError, "CONFIG_REQUIRED"):
            authorize_and_confirm(reader, prompt)
        prompt.assert_not_called()

    def test_cancel(self):
        with self.assertRaisesRegex(ConfirmationError, "CANCELLED"):
            confirm_number(TEST_NUMBER, Mock(side_effect=EOFError))

    def test_no_secret_in_log(self):
        with patch("sys.stderr") as stderr:
            authorize_and_confirm(lambda: {"owner_phone": TEST_NUMBER}, lambda _: TEST_NUMBER)
            self.assertNotIn(TEST_NUMBER, repr(stderr.mock_calls))


if __name__ == "__main__":
    unittest.main()
