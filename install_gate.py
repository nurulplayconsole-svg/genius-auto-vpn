"""Confirmation only. This function is not a recovery authentication mechanism.

The installer must first obtain the expected owner number using an authenticated
private configuration service (for example an IAM-authorized GCS object).
Never embed a real number or its low-entropy hash in a public installer.
The calling installer must separately authorize access to any recovery backup.
"""
import getpass
import hmac
import re
import sys


class ConfirmationError(RuntimeError):
    pass


def confirm_number(expected_phone, prompt=getpass.getpass):
    """Require the exact eight-digit local number; no normalization or retries."""
    if not isinstance(expected_phone, str) or re.fullmatch(r"[0-9]{8}", expected_phone) is None:
        raise ConfirmationError("INSTALL_AUTHORIZED_CONFIG_REQUIRED")
    try:
        entered = prompt("Qatar mobile number: ")
    except (EOFError, KeyboardInterrupt, OSError):
        raise ConfirmationError("INSTALL_CONFIRMATION_CANCELLED") from None
    if not isinstance(entered, str) or re.fullmatch(r"[0-9]{8}", entered) is None:
        raise ConfirmationError("INSTALL_CONFIRMATION_DENIED")
    if not hmac.compare_digest(entered, expected_phone):
        raise ConfirmationError("INSTALL_CONFIRMATION_DENIED")


def authorize_and_confirm(private_config_reader, prompt=getpass.getpass):
    """Caller-supplied reader must perform independent IAM authentication.
    Fail closed before prompting or modifying the host if authorization fails.
    """
    try:
        config = private_config_reader()
        expected = config["owner_phone"]
    except Exception:
        raise ConfirmationError("INSTALL_AUTHORIZED_CONFIG_REQUIRED") from None
    confirm_number(expected, prompt)
    print("INSTALL_CONFIRMATION=PASS", file=sys.stderr)
