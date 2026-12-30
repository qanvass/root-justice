import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from artex_antidote import cli, signing
from artex_antidote.appaudit import AppAuditLedger


class OptionalTests(unittest.TestCase):
    def test_absent_backend(self):
        with patch.dict("sys.modules", {"cryptography": None, "cryptography.exceptions": None}):
            with self.assertRaisesRegex(ValueError, "optional"):
                signing.verify_ed25519("missing", "missing")


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional Ed25519 extra")
class EdTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization as pem
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = Path(folder.name)
        key = Ed25519PrivateKey.generate()
        self.private, self.public, self.payload = [str(base / f) for f in ("private", "public", "ledger")]
        Path(self.private).write_bytes(key.private_bytes(
            pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
        Path(self.public).write_bytes(key.public_key().public_bytes(
            pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo))
        AppAuditLedger(self.payload).append({"kind": "auth.sign_in"})

    def command(self, *args):
        with patch("sys.argv", ["root-justice", *args]), redirect_stdout(io.StringIO()):
            try:
                cli.main()
            except SystemExit as exc:
                return exc.code
        return 0

    def test_cli_and_tampering(self):
        self.assertEqual(self.command("sign-bundle", self.payload, "--private-key", self.private), 0)
        for status in (0, 1):
            for command in (["verify-bundle"], ["verify-evidence", "--evidence"]):
                self.assertEqual(self.command(*command, self.payload, "--public-key", self.public), status)
            # Whitespace changes the bytes but leaves the JSON chain intact.
            with open(self.payload, "a") as stream:
                stream.write("\n")

    def test_metadata_and_wrong_key_type(self):
        signing.sign_ed25519(self.payload, self.private)
        self.assertFalse(signing.verify_ed25519(self.payload, self.private))
        sidecar = Path(self.payload + signing.SIG_SUFFIX)
        data = json.loads(sidecar.read_text())
        data["timestamp"] = "changed"
        sidecar.write_text(json.dumps(data))
        self.assertFalse(signing.verify_ed25519(self.payload, self.public))
        with self.assertRaises(ValueError):
            signing.sign_ed25519(self.payload, self.private, sig_path=self.payload)
