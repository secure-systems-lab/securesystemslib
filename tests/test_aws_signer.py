"""Offline AWS KMS request and signature interoperability tests."""

import copy
import hashlib
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)

from securesystemslib.exceptions import (
    KeyMismatchError,
    UnsupportedAlgorithmError,
    UnverifiedSignatureError,
)
from securesystemslib.signer import AWSSigner, CryptoSigner, Signer, SSlibKey
from securesystemslib.signer._aws_signer import AWS_IMPORT_ERROR
from securesystemslib.signer._key import MLDSA_IMPORT_ERROR

try:
    import boto3
    from botocore.stub import Stubber
except ImportError:
    pass  # The AWS extra is optional; the class below is skipped without it.


PEMS_DIR = Path(__file__).parent / "data" / "pems"
KEY_ID = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
MLDSA_VARIANTS = (
    ("mldsa44", "ML_DSA_44", "ml-dsa-44/1"),
    ("mldsa65", "ML_DSA_65", "ml-dsa-65/1"),
    ("mldsa87", "ML_DSA_87", "ml-dsa-87/1"),
)


def load_private_key(name):
    """Load existing repository fixtures instead of creating AWS resources."""
    return load_pem_private_key(
        (PEMS_DIR / f"{name}_private.pem").read_bytes(), password=None
    )


def public_key_response(private_key, key_spec, algorithms):
    """Build the documented GetPublicKey response shape from a native key."""
    return {
        "KeyId": KEY_ID,
        "KeyUsage": "SIGN_VERIFY",
        "KeySpec": key_spec,
        "SigningAlgorithms": algorithms,
        "PublicKey": private_key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        ),
    }


@unittest.skipIf(AWS_IMPORT_ERROR is not None, AWS_IMPORT_ERROR or "")
class TestAWSSigner(unittest.TestCase):
    """Use Stubber so neither credentials nor a live AWS service are needed."""

    def setUp(self):
        self.client = boto3.client(
            "kms",
            region_name="us-east-1",
            aws_access_key_id="test",
            aws_secret_access_key="test",
        )
        self.stubber = Stubber(self.client)
        self.stubber.activate()
        self.addCleanup(self.stubber.deactivate)
        self.addCleanup(self.client.close)
        client_patch = patch(
            "securesystemslib.signer._aws_signer.boto3.client",
            return_value=self.client,
        )
        self.client_factory = client_patch.start()
        self.addCleanup(client_patch.stop)

    def tearDown(self):
        self.stubber.assert_no_pending_responses()

    @unittest.skipIf(MLDSA_IMPORT_ERROR is not None, MLDSA_IMPORT_ERROR or "")
    def test_mldsa_import_default_and_explicit_schemes(self):
        for name, key_spec, scheme in MLDSA_VARIANTS:
            private_key = load_private_key(name)
            response = public_key_response(private_key, key_spec, ["ML_DSA_SHAKE_256"])
            for requested_scheme in (None, scheme):
                with self.subTest(key_spec=key_spec, scheme=requested_scheme):
                    self.stubber.add_response(
                        "get_public_key", response, {"KeyId": KEY_ID}
                    )
                    uri, public_key = AWSSigner.import_(KEY_ID, requested_scheme)
                    self.assertEqual(uri, f"awskms:{KEY_ID}")
                    self.assertEqual(public_key.keytype, "ml-dsa")
                    self.assertEqual(public_key.scheme, scheme)
                    self.assertEqual(
                        public_key,
                        SSlibKey.from_crypto(private_key.public_key()),
                    )

    @unittest.skipIf(MLDSA_IMPORT_ERROR is not None, MLDSA_IMPORT_ERROR or "")
    def test_mldsa_sign_and_verify(self):
        for name, _, scheme in MLDSA_VARIANTS:
            private_key = load_private_key(name)
            public_key = SSlibKey.from_crypto(private_key.public_key())
            signer = Signer.from_priv_key_uri(f"awskms:{KEY_ID}", public_key)
            for payload in (b"", b"artifact metadata", b"a" * 8193):
                with self.subTest(scheme=scheme, payload_length=len(payload)):
                    # TAP 21 v1, expressed independently of the signing helper.
                    message = b"tuf\x01" + hashlib.sha512(payload).digest()
                    signature_bytes = private_key.sign(message)
                    self.stubber.add_response(
                        "sign",
                        {
                            "KeyId": KEY_ID,
                            "SigningAlgorithm": "ML_DSA_SHAKE_256",
                            "Signature": signature_bytes,
                        },
                        {
                            "KeyId": KEY_ID,
                            "SigningAlgorithm": "ML_DSA_SHAKE_256",
                            "MessageType": "RAW",
                            "Message": message,
                        },
                    )
                    signature = signer.sign(payload)
                    self.assertEqual(signature.keyid, public_key.keyid)
                    public_key.verify_signature(signature, payload)
                    with self.assertRaises(UnverifiedSignatureError):
                        public_key.verify_signature(signature, payload + b"!")

    @unittest.skipIf(MLDSA_IMPORT_ERROR is not None, MLDSA_IMPORT_ERROR or "")
    def test_mldsa_rejects_inconsistent_key_specs(self):
        for name, key_spec, _ in MLDSA_VARIANTS:
            private_key = load_private_key(name)
            for claimed_spec in (
                "ML_DSA_44",
                "ML_DSA_65",
                "ML_DSA_87",
                "RSA_2048",
                None,
            ):
                if key_spec == claimed_spec:
                    continue
                with self.subTest(actual=key_spec, claimed=claimed_spec):
                    response = public_key_response(
                        private_key, claimed_spec, ["ML_DSA_SHAKE_256"]
                    )
                    if claimed_spec is None:
                        del response["KeySpec"]
                    self.stubber.add_response(
                        "get_public_key", response, {"KeyId": KEY_ID}
                    )
                    with self.assertRaises(KeyMismatchError):
                        AWSSigner.import_(KEY_ID)

    @unittest.skipIf(MLDSA_IMPORT_ERROR is not None, MLDSA_IMPORT_ERROR or "")
    def test_mldsa_rejects_requested_scheme_mismatch(self):
        response = public_key_response(
            load_private_key("mldsa65"), "ML_DSA_65", ["ML_DSA_SHAKE_256"]
        )
        for scheme in ("ml-dsa-44/1", "ml-dsa-87/1", "rsassa-pss-sha256"):
            with self.subTest(scheme=scheme):
                self.stubber.add_response("get_public_key", response, {"KeyId": KEY_ID})
                with self.assertRaises(KeyMismatchError):
                    AWSSigner.import_(KEY_ID, scheme)

    def test_mldsa_rejects_classical_public_key(self):
        for name in ("rsa", "ecdsa"):
            with self.subTest(key=name):
                response = public_key_response(
                    load_private_key(name), "ML_DSA_65", ["ML_DSA_SHAKE_256"]
                )
                self.stubber.add_response("get_public_key", response, {"KeyId": KEY_ID})
                with self.assertRaises(KeyMismatchError):
                    AWSSigner.import_(KEY_ID)

    @unittest.skipIf(MLDSA_IMPORT_ERROR is not None, MLDSA_IMPORT_ERROR or "")
    def test_mldsa_requires_advertised_signing_algorithm(self):
        response = public_key_response(
            load_private_key("mldsa65"), "ML_DSA_65", ["ECDSA_SHA_256"]
        )
        self.stubber.add_response("get_public_key", response, {"KeyId": KEY_ID})
        with self.assertRaises(UnsupportedAlgorithmError):
            AWSSigner.import_(KEY_ID)

    @unittest.skipIf(MLDSA_IMPORT_ERROR is not None, MLDSA_IMPORT_ERROR or "")
    def test_mldsa_rejects_inconsistent_stored_public_key(self):
        public_key = SSlibKey.from_crypto(load_private_key("mldsa65").public_key())
        cases = (
            ("ml-dsa", "ml-dsa-44/1", public_key.keyval, KeyMismatchError),
            ("rsa", "ml-dsa-65/1", public_key.keyval, UnsupportedAlgorithmError),
            ("ml-dsa", "ml-dsa-65/2", public_key.keyval, UnsupportedAlgorithmError),
            (
                "ml-dsa",
                "ml-dsa-65/1",
                SSlibKey.from_crypto(load_private_key("rsa").public_key()).keyval,
                KeyMismatchError,
            ),
        )
        for keytype, scheme, keyval, error in cases:
            with self.subTest(keytype=keytype, scheme=scheme, error=error):
                supplied_key = SSlibKey("test", keytype, scheme, copy.deepcopy(keyval))
                with self.assertRaises(error):
                    Signer.from_priv_key_uri(f"awskms:{KEY_ID}", supplied_key)
        self.client_factory.assert_not_called()

    def test_classical_import_sign_and_verify(self):
        cases = (
            (
                "rsa",
                "RSA_2048",
                (
                    "rsassa-pss-sha256",
                    "rsassa-pss-sha384",
                    "rsassa-pss-sha512",
                    "rsa-pkcs1v15-sha256",
                    "rsa-pkcs1v15-sha384",
                    "rsa-pkcs1v15-sha512",
                ),
            ),
            ("ecdsa", "ECC_NIST_P256", ("ecdsa-sha2-nistp256",)),
            ("ecdsa_secp384r1", "ECC_NIST_P384", ("ecdsa-sha2-nistp384",)),
        )
        payload = b"classical artifact metadata" * 512
        for name, key_spec, schemes in cases:
            private_key = load_private_key(name)
            algorithms = [AWSSigner.aws_algos[scheme] for scheme in schemes]
            response = public_key_response(private_key, key_spec, algorithms)
            for requested_scheme in (None, *schemes):
                scheme = requested_scheme or schemes[0]
                with self.subTest(key_spec=key_spec, scheme=requested_scheme):
                    self.stubber.add_response(
                        "get_public_key", response, {"KeyId": KEY_ID}
                    )
                    uri, public_key = AWSSigner.import_(KEY_ID, requested_scheme)
                    self.assertEqual(public_key.scheme, scheme)
                    signer = Signer.from_priv_key_uri(uri, public_key)
                    signature = CryptoSigner(private_key, public_key).sign(payload)
                    digest = hashlib.new(
                        public_key.get_hash_algorithm_name(), payload
                    ).digest()
                    self.stubber.add_response(
                        "sign",
                        {"Signature": bytes.fromhex(signature.signature)},
                        {
                            "KeyId": KEY_ID,
                            "SigningAlgorithm": AWSSigner.aws_algos[scheme],
                            "MessageType": "DIGEST",
                            "Message": digest,
                        },
                    )
                    public_key.verify_signature(signer.sign(payload), payload)

    def test_unknown_classical_algorithm_rejected_before_public_key_parsing(self):
        self.stubber.add_response(
            "get_public_key",
            {"SigningAlgorithms": ["ECDSA_SHA_512"], "PublicKey": b"unused"},
            {"KeyId": KEY_ID},
        )
        with self.assertRaises(UnsupportedAlgorithmError):
            AWSSigner.import_(KEY_ID)


if __name__ == "__main__":
    unittest.main()
