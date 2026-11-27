import json
import unittest
from unittest.mock import Mock, patch

import install_gate as gate
import private_config as private

# Entirely synthetic placeholders; not an actual owner's identifiers.
VALUES = ("00000000", "TEST00001", "00000000000")


def prompt(values):
    return Mock(side_effect=list(values))


class IdentityConfirm(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = gate.make_identity_config(VALUES)

    def test_exact_match(self):
        p = prompt(VALUES)
        gate.confirm_identity(self.config, p)
        self.assertEqual(p.call_count, 3)

    def test_each_field_must_match(self):
        for i, replacement in enumerate(("00000001", "TEST00002", "00000000001")):
            wrong = list(VALUES)
            wrong[i] = replacement
            with self.subTest(index=i), self.assertRaisesRegex(gate.ConfirmationError, "DENIED"):
                gate.confirm_identity(self.config, prompt(wrong))

    def test_case_and_space_are_not_normalized(self):
        for vals in ((VALUES[0],VALUES[1].lower(),VALUES[2]),
                     (VALUES[0]+" ",VALUES[1],VALUES[2]),
                     (VALUES[0],VALUES[1],VALUES[2]+" ")):
            with self.assertRaisesRegex(gate.ConfirmationError,"DENIED"):
                gate.confirm_identity(self.config,prompt(vals))

    def test_private_config(self):
        d=private.validate(self.config)
        self.assertEqual(d["schema"],2)
        self.assertEqual(d["collector_url"],private.DEFAULT_COLLECTOR_URL)
        for change in ({"identity_salt":"a"}, {"identity_verifier":"b"},
                       {"owner_phone":"00000000"}, {"schema":1},
                       {"owner_passport":"TEST00001"}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                private.validate({**self.config,**change})

    def test_no_legacy_bypass(self):
        p=Mock()
        with self.assertRaisesRegex(gate.ConfirmationError,"CONFIG_REQUIRED"):
            gate.confirm_identity({"schema":1,"owner_phone":"00000000"},p)
        p.assert_not_called()

    def test_no_cleartext_in_verifier_or_log(self):
        data=json.dumps(self.config)
        for value in VALUES:
            self.assertNotIn(value,data)
        with patch("sys.stderr") as log:
            gate.authorize_and_confirm_identity(lambda:self.config,prompt(VALUES))
            for value in VALUES:
                self.assertNotIn(value,repr(log.mock_calls))

    def test_private_reader_must_succeed(self):
        p=Mock()
        with self.assertRaisesRegex(gate.ConfirmationError,"CONFIG_REQUIRED"):
            gate.authorize_and_confirm_identity(Mock(side_effect=PermissionError("denied")),p)
        p.assert_not_called()

    def test_cancelled(self):
        with self.assertRaisesRegex(gate.ConfirmationError,"CANCELLED"):
            gate.confirm_identity(self.config,Mock(side_effect=EOFError))

    def test_new_salt(self):
        d=gate.make_identity_config(VALUES)
        self.assertNotEqual(d["identity_salt"],self.config["identity_salt"])
        self.assertNotEqual(d["identity_verifier"],self.config["identity_verifier"])
        gate.confirm_identity(d,prompt(VALUES))
