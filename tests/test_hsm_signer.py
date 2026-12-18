"""Test HSMSigner"""

import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

try:
    import pkcs11
    from asn1crypto.keys import (
        ECDomainParameters,
        NamedCurve,
    )

    HAVE_PKCS11 = True
except ImportError:
    HAVE_PKCS11 = False

from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP256R1,
    SECP384R1,
    SECP521R1,
)

from securesystemslib.exceptions import UnverifiedSignatureError
from securesystemslib.signer import HSMSigner, Signer


@unittest.skipUnless(
    HAVE_PKCS11 and os.environ.get("PYKCS11LIB"),
    "set PYKCS11LIB to SoftHSM lib path and install python-pkcs11",
)
class TestHSM(unittest.TestCase):
    """Test HSMSigner with SoftHSM

    Requirements:
    - install SoftHSM2
    - set environment variable ``PYKCS11LIB`` to SoftHSM library path

    See .github/workflows/hsm.yml for how this can be done on Linux, macOS and Windows.
    """

    hsm_keyid = 1
    hsm_keyid_default = 2
    hsm_keyid_odd = 258
    hsm_keyid_priv = 512
    hsm_user_pin = "123456"
    token_label = "Test SoftHSM"

    @staticmethod
    def _generate_key_pair(session, keyid, curve, is_pubkey_private=False):
        "Create ecdsa key pair on hsm"
        params = ECDomainParameters(name="named", value=NamedCurve(curve.name)).dump()
        cka_id = pkcs11.util.biginteger(keyid)

        public_template = {
            pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PUBLIC_KEY,
            pkcs11.Attribute.PRIVATE: is_pubkey_private,
            pkcs11.Attribute.TOKEN: True,
            pkcs11.Attribute.ENCRYPT: False,
            pkcs11.Attribute.VERIFY: True,
            pkcs11.Attribute.WRAP: False,
            pkcs11.Attribute.KEY_TYPE: pkcs11.KeyType.EC,
            pkcs11.Attribute.EC_PARAMS: params,
            pkcs11.Attribute.LABEL: curve.name,
            pkcs11.Attribute.ID: cka_id,
        }
        private_template = {
            pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PRIVATE_KEY,
            pkcs11.Attribute.KEY_TYPE: pkcs11.KeyType.EC,
            pkcs11.Attribute.TOKEN: True,
            pkcs11.Attribute.SENSITIVE: True,
            pkcs11.Attribute.DECRYPT: False,
            pkcs11.Attribute.SIGN: True,
            pkcs11.Attribute.UNWRAP: False,
            pkcs11.Attribute.LABEL: curve.name,
            pkcs11.Attribute.ID: cka_id,
        }

        session.generate_keypair(
            pkcs11.KeyType.EC,
            256,
            store=True,
            mechanism=pkcs11.Mechanism.EC_KEY_PAIR_GEN,
            public_template=public_template,
            private_template=private_template,
        )

    @classmethod
    def setUpClass(cls):
        """Initialize SoftHSM token and generate ecdsa test keys"""

        # Configure SoftHSM to create test token in temporary test directory
        cls.original_cwd = os.getcwd()
        cls.test_dir = os.path.realpath(tempfile.mkdtemp())
        os.chdir(cls.test_dir)

        with open("softhsm2.conf", "w", encoding="utf-8") as f:
            f.write("directories.tokendir = " + os.path.join(cls.test_dir, ""))
        os.environ["SOFTHSM2_CONF"] = os.path.join(cls.test_dir, "softhsm2.conf")

        # Initialize the token using softhsm2-util
        subprocess.run(
            [
                "softhsm2-util",
                "--init-token",
                "--slot",
                "0",
                "--label",
                cls.token_label,
                "--so-pin",
                "abcd",
                "--pin",
                cls.hsm_user_pin,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        lib = pkcs11.lib(os.environ["PYKCS11LIB"])
        token = lib.get_token(token_label=cls.token_label)

        with token.open(rw=True, user_pin=cls.hsm_user_pin) as session:
            # Generate test ecdsa key pairs for curves secp256r1 and secp384r1 on test token
            cls._generate_key_pair(session, cls.hsm_keyid, SECP256R1)
            cls._generate_key_pair(session, cls.hsm_keyid_default, SECP384R1)
            cls._generate_key_pair(session, cls.hsm_keyid_odd, SECP256R1)
            cls._generate_key_pair(
                session, cls.hsm_keyid_priv, SECP256R1, is_pubkey_private=True
            )

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.original_cwd)
        shutil.rmtree(cls.test_dir)
        del os.environ["SOFTHSM2_CONF"]

    def test_hsm(self):
        """Test HSM key export and signing."""

        for hsm_keyid in [self.hsm_keyid, self.hsm_keyid_default, self.hsm_keyid_odd]:
            _, key = HSMSigner.import_(hsm_keyid, self.token_label)
            signer = HSMSigner(
                hsm_keyid, key, lambda sec: self.hsm_user_pin, self.token_label
            )
            sig = signer.sign(b"DATA")
            key.verify_signature(sig, b"DATA")

            with self.assertRaises(UnverifiedSignatureError):
                key.verify_signature(sig, b"NOT DATA")

    def test_hsm_uri(self):
        """Test HSM default key export and signing from URI."""

        # default import
        uri, key = HSMSigner.import_()
        signer = Signer.from_priv_key_uri(uri, key, lambda sec: self.hsm_user_pin)
        sig = signer.sign(b"DATA")
        key.verify_signature(sig, b"DATA")
        with self.assertRaises(UnverifiedSignatureError):
            key.verify_signature(sig, b"NOT DATA")

        # import using arguments
        uri, key = HSMSigner.import_(self.hsm_keyid_default, self.token_label)
        signer = Signer.from_priv_key_uri(uri, key, lambda sec: self.hsm_user_pin)
        sig = signer.sign(b"DATA")
        key.verify_signature(sig, b"DATA")
        with self.assertRaises(UnverifiedSignatureError):
            key.verify_signature(sig, b"NOT DATA")

    def test_hsm_private_pubkey(self):
        """Test import_() PIN fallback when public key has CKA_PRIVATE=True."""

        # Test pub key not found without pin
        with self.assertRaises(Exception) as context:
            _, _ = HSMSigner.import_(self.hsm_keyid_priv, self.token_label)
        self.assertIn("No keys found unauthenticated", str(context.exception))

        # Test with bad pin
        bad_pinh = mock.Mock(return_value="987")
        with self.assertRaises(Exception) as context:
            _, _ = HSMSigner.import_(
                self.hsm_keyid_priv, self.token_label, secrets_handler=bad_pinh
            )
        bad_pinh.assert_called_once_with(f"pin for {self.token_label}")

        # And check sign ok cases (good pin or not required pin)
        for hsm_keyid in [
            self.hsm_keyid,
            self.hsm_keyid_default,
            self.hsm_keyid_odd,
            self.hsm_keyid_priv,
        ]:
            good_pinh = mock.Mock(return_value=self.hsm_user_pin)
            _, key = HSMSigner.import_(
                hsm_keyid, self.token_label, secrets_handler=good_pinh
            )
            # Pin handler must be called only if public key is private
            if hsm_keyid == self.hsm_keyid_priv:
                good_pinh.assert_called_once_with(f"pin for {self.token_label}")
            else:
                good_pinh.assert_not_called()

            good_pinh.reset_mock()
            signer = HSMSigner(hsm_keyid, key, good_pinh, self.token_label)
            sig = signer.sign(b"DATA")
            good_pinh.assert_called_once_with(f"pin for {self.token_label}")
            key.verify_signature(sig, b"DATA")

            with self.assertRaises(UnverifiedSignatureError):
                key.verify_signature(sig, b"NOT DATA")

    def test_hsm_import_all(self):
        """Test importing all public keys from a single HSM token."""
        # Unauthenticated import returns all non-private supported keys
        imported = HSMSigner.import_all()
        expected_uris = [
            f"hsm:{kid}?label=Test+SoftHSM"
            for kid in [self.hsm_keyid, self.hsm_keyid_default, self.hsm_keyid_odd]
        ]
        self.assertEqual([uri for uri, _ in imported], expected_uris)

        # Label filter returns the same set
        self.assertEqual(
            [uri for uri, _ in HSMSigner.import_all(token_label=self.token_label)],
            expected_uris,
        )

        # Unknown label raises ValueError listing available tokens
        with self.assertRaisesRegex(
            ValueError,
            rf"No PKCS#11 token found for label Nonexistent Token \(found: {self.token_label}\)",
        ):
            HSMSigner.import_all(token_label="Nonexistent Token")

        # sign() checks token existence before requesting PIN
        _, key = HSMSigner.import_(self.hsm_keyid_default, self.token_label)
        missing_pinh = mock.Mock(return_value=self.hsm_user_pin)
        missing_signer = HSMSigner(
            self.hsm_keyid_default, key, missing_pinh, "Nonexistent Token"
        )
        with self.assertRaisesRegex(
            ValueError,
            rf"No PKCS#11 token found for label Nonexistent Token \(found: {self.token_label}\)",
        ):
            missing_signer.sign(b"DATA")
        missing_pinh.assert_not_called()

        # Authenticated import also includes CKA_PRIVATE public keys
        good_pinh = mock.Mock(return_value=self.hsm_user_pin)
        imported_all = HSMSigner.import_all(secrets_handler=good_pinh)
        good_pinh.assert_called_once_with(f"pin for {self.token_label}")
        expected_all_uris = [
            f"hsm:{kid}?label=Test+SoftHSM"
            for kid in [
                self.hsm_keyid,
                self.hsm_keyid_default,
                self.hsm_keyid_odd,
                self.hsm_keyid_priv,
            ]
        ]
        self.assertEqual([uri for uri, _ in imported_all], expected_all_uris)

        # Every returned (uri, key) can sign and verify
        for uri, key in imported_all:
            signer = Signer.from_priv_key_uri(uri, key, lambda sec: self.hsm_user_pin)
            sig = signer.sign(b"DATA")
            key.verify_signature(sig, b"DATA")

    def test_hsm_import_all_multi_token_and_filtering(self):
        """Test import_all() across multiple tokens and skipping unsupported/duplicate keys."""
        second_label = "Test SoftHSM 2"
        second_pin = "654321"
        subprocess.run(
            [
                "softhsm2-util",
                "--init-token",
                "--free",
                "--label",
                second_label,
                "--so-pin",
                "abcd",
                "--pin",
                second_pin,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        try:
            lib = pkcs11.lib(os.environ["PYKCS11LIB"])
            lib.reinitialize()
            token2 = lib.get_token(token_label=second_label)
            with token2.open(rw=True, user_pin=second_pin) as session:
                self._generate_key_pair(session, 1, SECP384R1)
                # Unsupported curve and duplicate keyid should be skipped
                self._generate_key_pair(session, 10, SECP521R1)
                self._generate_key_pair(session, 11, SECP256R1)
                self._generate_key_pair(session, 11, SECP256R1)

            # import_() without label fails when multiple tokens are present
            with self.assertRaisesRegex(
                ValueError,
                rf"Multiple PKCS#11 tokens found \(.*{self.token_label}.*\)",
            ):
                HSMSigner.import_()

            # sign() with unlabeled URI fails before requesting PIN
            _, key1 = HSMSigner.import_(self.hsm_keyid_default, self.token_label)
            unlabeled_pinh = mock.Mock(return_value=self.hsm_user_pin)
            unlabeled_signer = HSMSigner(self.hsm_keyid_default, key1, unlabeled_pinh)
            with self.assertRaisesRegex(ValueError, "Multiple PKCS#11 tokens found"):
                unlabeled_signer.sign(b"DATA")
            unlabeled_pinh.assert_not_called()

            # import_all() discovers keys across both tokens and skips 10 & 11
            imported = HSMSigner.import_all()
            uris = {uri for uri, _ in imported}
            self.assertEqual(
                uris,
                {
                    "hsm:1?label=Test+SoftHSM",
                    "hsm:2?label=Test+SoftHSM",
                    "hsm:258?label=Test+SoftHSM",
                    "hsm:1?label=Test+SoftHSM+2",
                },
            )

            # Filtering by token_label returns only that token's keys
            imported_t2 = HSMSigner.import_all(token_label=second_label)
            self.assertEqual(
                [uri for uri, _ in imported_t2],
                ["hsm:1?label=Test+SoftHSM+2"],
            )

            # Authenticated multi-token import passes each token's label in the prompt
            pin_by_prompt = {
                f"pin for {self.token_label}": self.hsm_user_pin,
                f"pin for {second_label}": second_pin,
            }
            multi_pinh = mock.Mock(side_effect=lambda msg: pin_by_prompt[msg])
            imported_auth = HSMSigner.import_all(secrets_handler=multi_pinh)
            self.assertEqual(
                {uri for uri, _ in imported_auth},
                uris | {"hsm:512?label=Test+SoftHSM"},
            )
            self.assertEqual(
                {call.args[0] for call in multi_pinh.call_args_list},
                set(pin_by_prompt),
            )

            # Verify signing works for keys on both tokens
            pins = {
                "Test+SoftHSM": self.hsm_user_pin,
                "Test+SoftHSM+2": second_pin,
            }
            for uri, key in imported:
                pin = next(p for lbl, p in pins.items() if uri.endswith(lbl))
                signer = Signer.from_priv_key_uri(uri, key, lambda sec, p=pin: p)
                sig = signer.sign(b"DATA")
                key.verify_signature(sig, b"DATA")
        finally:
            subprocess.run(
                ["softhsm2-util", "--delete-token", "--token", second_label],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            pkcs11.lib(os.environ["PYKCS11LIB"]).reinitialize()


# Run the unit tests.
if __name__ == "__main__":
    unittest.main()
