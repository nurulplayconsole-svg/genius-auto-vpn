"""Confirmation only. This function is not a recovery authentication mechanism.

The installer must first obtain private confirmation settings through an
independently authorized channel. Never embed real identity document numbers
or their low-entropy verifiers in a public installer.
The calling installer must separately authorize access to any recovery backup.
"""
import argparse
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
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


# Schema 2: exact, case-sensitive local confirmation of all three fields.
# This is not identity proof, remote authentication, or a recovery-key KDF.
# Keep the salted verifier private too: identity numbers are guessable.
FIELD_PROMPTS = (
    ("Qatar mobile number: ", r"[0-9]{8}"),
    ("Passport number: ", r"[A-Z0-9]{5,15}"),
    ("Qatar ID number: ", r"[0-9]{11}"),
)


def valid_identity_config(config):
    return (isinstance(config, dict) and type(config.get("schema")) is int
            and config["schema"] == 2
            and isinstance(config.get("identity_salt"), str)
            and re.fullmatch(r"[a-f0-9]{64}", config["identity_salt"]) is not None
            and isinstance(config.get("identity_verifier"), str)
            and re.fullmatch(r"[a-f0-9]{64}", config["identity_verifier"]) is not None)


def read_identity(prompt=getpass.getpass):
    try:
        values = tuple(prompt(label) for label, _ in FIELD_PROMPTS)
    except (EOFError, KeyboardInterrupt, OSError):
        raise ConfirmationError("INSTALL_CONFIRMATION_CANCELLED") from None
    if not all(isinstance(value, str) and re.fullmatch(pattern, value)
               for value, (_, pattern) in zip(values, FIELD_PROMPTS)):
        raise ConfirmationError("INSTALL_CONFIRMATION_DENIED")
    return values


def identity_verifier(values, salt):
    if (len(values) != len(FIELD_PROMPTS)
            or not all(isinstance(v, str) and re.fullmatch(pattern, v)
                       for v, (_, pattern) in zip(values, FIELD_PROMPTS))
            or not isinstance(salt, bytes) or len(salt) != 32):
        raise ConfirmationError("INSTALL_CONFIRMATION_DENIED")
    # Delimit fields unambiguously, with a fixed domain separator.
    message = b"GENIUS-R81-OWNER-CONFIRMATION-v2\0" + b"\0".join(v.encode("ascii") for v in values)
    return hashlib.scrypt(message, salt=salt, n=2**15, r=8, p=1,
                          maxmem=128*1024*1024, dklen=32)


def make_identity_config(values):
    salt = secrets.token_bytes(32)
    return {"schema": 2, "identity_salt": salt.hex(),
            "identity_verifier": identity_verifier(values, salt).hex()}


def confirm_identity(config, prompt=getpass.getpass):
    if not valid_identity_config(config):
        raise ConfirmationError("INSTALL_AUTHORIZED_CONFIG_REQUIRED")
    entered = read_identity(prompt)
    computed = identity_verifier(entered, bytes.fromhex(config["identity_salt"]))
    if not hmac.compare_digest(computed, bytes.fromhex(config["identity_verifier"])):
        raise ConfirmationError("INSTALL_CONFIRMATION_DENIED")


def authorize_and_confirm_identity(private_config_reader, prompt=getpass.getpass):
    # This callback must be independently authenticated. Never use a public
    # config file or disclose the verifier to an untrusted client.
    try:
        config = private_config_reader()
    except Exception:
        raise ConfirmationError("INSTALL_AUTHORIZED_CONFIG_REQUIRED") from None
    confirm_identity(config, prompt)
    print("INSTALL_IDENTITY_CONFIRMATION=PASS", file=sys.stderr)


def provision_config(path, prompt=getpass.getpass):
    # One-time private enrollment; no actual identifiers are stored, printed
    # or passed in argv. Do not place output on GitHub or the doomed old VPS.
    path = Path(path)
    if (os.geteuid() != 0 or not path.is_absolute() or
            os.path.lexists(path)):
        raise ConfirmationError("PRIVATE_CONFIG_DESTINATION")
    for directory in (path.parent, *path.parent.parents):
        mode = directory.lstat()
        if (not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0
                or mode.st_mode & 0o022):
            raise ConfirmationError("PRIVATE_CONFIG_DESTINATION")
    if path.parent.lstat().st_mode & 0o077:
        raise ConfirmationError("PRIVATE_CONFIG_DESTINATION")
    values = read_identity(prompt)
    config = make_identity_config(values)
    confirm_identity(config, prompt)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(config, out, sort_keys=True, separators=(",", ":"))
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    print("RESULT=R81_PRIVATE_IDENTITY_CONFIG_CREATED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Private local installer confirmation enrollment")
    parser.add_argument("--init-private-config", metavar="ABSOLUTE_PATH", required=True)
    args = parser.parse_args()
    try:
        if not sys.stdin.isatty():
            raise ConfirmationError("INTERACTIVE_TERMINAL_REQUIRED")
        provision_config(args.init_private_config)
    except (Exception, KeyboardInterrupt) as e:
        print("RESULT=R81_IDENTITY_REVIEW_" +
              (str(e) if isinstance(e, ConfirmationError) else type(e).__name__),
              file=sys.stderr)
        raise SystemExit(1) from None
