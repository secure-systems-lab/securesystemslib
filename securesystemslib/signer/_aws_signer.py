"""Signer implementation for AWS Key Management Service"""

from __future__ import annotations

import hashlib
import logging
from urllib import parse

from securesystemslib.exceptions import (
    KeyMismatchError,
    UnsupportedAlgorithmError,
    UnsupportedLibraryError,
)
from securesystemslib.signer._constants import (
    ECDSA_SHA2_NISTP256,
    ECDSA_SHA2_NISTP384,
    KEY_TYPE_ECDSA,
    KEY_TYPE_MLDSA,
    KEY_TYPE_RSA,
    MLDSA_44_1,
    MLDSA_65_1,
    MLDSA_87_1,
    RSA_PKCS1V15_SHA256,
    RSA_PKCS1V15_SHA384,
    RSA_PKCS1V15_SHA512,
    RSASSA_PSS_SHA256,
    RSASSA_PSS_SHA384,
    RSASSA_PSS_SHA512,
)
from securesystemslib.signer._key import Key, SSlibKey
from securesystemslib.signer._signer import SecretsHandler, Signature, Signer
from securesystemslib.signer._utils import compute_default_keyid, get_mldsa_payload

logger = logging.getLogger(__name__)

AWS_IMPORT_ERROR = None
try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
    from cryptography.hazmat.primitives import serialization
except ImportError:
    AWS_IMPORT_ERROR = "Signing with AWS KMS requires aws-kms and cryptography."


class AWSSigner(Signer):
    """AWS Key Management Service Signer.

    This Signer uses AWS KMS to sign, supporting RSA, EC and ML-DSA keys.
    RSA and EC payloads are hashed locally and sent as digests. ML-DSA uses the
    68-byte, domain-separated signing message defined by `TAP 21
    <https://github.com/theupdateframework/taps/blob/master/tap21.md>`_.

    The private key URI scheme is: ``awskms:<AWS_KEY_ID>``, where ``<AWS_KEY_ID>``
    can be a key ID, key ARN, alias name, or alias ARN.

    Authentication uses ambient credentials (typically environment variables such as
    ``AWS_ACCESS_KEY_ID``, ``AWS_SECRET_ACCESS_KEY``, and ``AWS_SESSION_TOKEN``)
    recognized by the boto3 SDK.

    For more details on AWS authentication, refer to the `AWS Command Line
    Interface User Guide
    <https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html>`_.

    The specific IAM permissions that AWSSigner needs are:

    * ``kms:GetPublicKey`` for ``AWSSigner.import_()``
    * ``kms:Sign`` for ``Signer.sign()``

    Raises:
        UnsupportedLibraryError: If boto3 or cryptography are not installed.
    """

    SCHEME = "awskms"

    # Ordered dict of securesystemslib schemes to aws signing algorithms
    # NOTE: the order matters when choosing a default (see _get_default_scheme)
    aws_algos = {
        ECDSA_SHA2_NISTP256: "ECDSA_SHA_256",
        ECDSA_SHA2_NISTP384: "ECDSA_SHA_384",
        # "ecdsa-sha2-nistp521": "ECDSA_SHA_512", # FIXME: needs SSlibKey support
        RSASSA_PSS_SHA256: "RSASSA_PSS_SHA_256",
        RSASSA_PSS_SHA384: "RSASSA_PSS_SHA_384",
        RSASSA_PSS_SHA512: "RSASSA_PSS_SHA_512",
        RSA_PKCS1V15_SHA256: "RSASSA_PKCS1_V1_5_SHA_256",
        RSA_PKCS1V15_SHA384: "RSASSA_PKCS1_V1_5_SHA_384",
        RSA_PKCS1V15_SHA512: "RSASSA_PKCS1_V1_5_SHA_512",
        MLDSA_44_1: "ML_DSA_SHAKE_256",
        MLDSA_65_1: "ML_DSA_SHAKE_256",
        MLDSA_87_1: "ML_DSA_SHAKE_256",
    }

    # All ML-DSA parameter sets share one AWS signing algorithm. KeySpec and
    # the actual public key must identify the securesystemslib scheme instead.
    aws_mldsa_schemes = {
        "ML_DSA_44": MLDSA_44_1,
        "ML_DSA_65": MLDSA_65_1,
        "ML_DSA_87": MLDSA_87_1,
    }

    def __init__(self, aws_key_id: str, public_key: SSlibKey):
        if AWS_IMPORT_ERROR:
            raise UnsupportedLibraryError(AWS_IMPORT_ERROR)

        if (
            public_key.keytype == KEY_TYPE_MLDSA
            or public_key.scheme in self.aws_mldsa_schemes.values()
        ):
            self._check_mldsa_key(public_key)

        self.aws_key_id = aws_key_id
        self._public_key = public_key
        self.client = boto3.client("kms")
        self.aws_algo = self.aws_algos[self.public_key.scheme]

    @classmethod
    def _check_mldsa_key(cls, public_key: SSlibKey) -> None:
        if (
            public_key.keytype != KEY_TYPE_MLDSA
            or public_key.scheme not in cls.aws_mldsa_schemes.values()
        ):
            raise UnsupportedAlgorithmError(
                f"Unsupported key ({public_key.keytype}/{public_key.scheme})"
            )
        native_key = serialization.load_pem_public_key(
            public_key.keyval["public"].encode("utf-8")
        )
        actual_key = SSlibKey.from_crypto(native_key)
        if (actual_key.keytype, actual_key.scheme) != (
            public_key.keytype,
            public_key.scheme,
        ):
            raise KeyMismatchError("ML-DSA scheme does not match the public key")

    @property
    def public_key(self) -> SSlibKey:
        return self._public_key

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: SecretsHandler | None = None,
    ) -> AWSSigner:
        if not isinstance(public_key, SSlibKey):
            raise ValueError(f"Expected SSlibKey for {priv_key_uri}")

        uri = parse.urlparse(priv_key_uri)

        if uri.scheme != cls.SCHEME:
            raise ValueError(f"AWSSigner does not support {priv_key_uri}")

        return cls(uri.path, public_key)

    @classmethod
    def _get_default_scheme(cls, supported_by_key: list[str]) -> str | None:
        # Iterate over supported AWS algorithms, pick the **first** that is also
        # supported by the key, and return the related securesystemslib scheme.
        for scheme, algo in cls.aws_algos.items():
            if algo in supported_by_key:
                return scheme
        return None

    @staticmethod
    def _get_keytype_for_scheme(scheme: str) -> str:
        if scheme.startswith(KEY_TYPE_ECDSA):
            return KEY_TYPE_ECDSA
        if scheme.startswith(KEY_TYPE_RSA):
            return KEY_TYPE_RSA
        raise RuntimeError

    @classmethod
    def import_(
        cls, aws_key_id: str, local_scheme: str | None = None
    ) -> tuple[str, SSlibKey]:
        """Loads a key and signer details from AWS KMS.

        Returns the private key uri and the public key. This method should only
        be called once per key: the uri and Key should be stored for later use.

        Arguments:
            aws_key_id: AWS KMS key ID.
            local_scheme: securesystemslib key scheme.
                If omitted, select a scheme supported by the key. ML-DSA's
                parameter set must match the key; RSA defaults to
                'rsassa-pss-sha256'.

        Raises:
            UnsupportedAlgorithmError: If the AWS KMS signing algorithm is
                unsupported.
            KeyMismatchError: If an ML-DSA key does not match its KeySpec or
                the requested scheme.
            BotoCoreError: Errors from the botocore library.
            ClientError: Errors related to AWS KMS client.

        Returns:
            A tuple of private key URI string and public key.
        """
        if AWS_IMPORT_ERROR:
            raise UnsupportedLibraryError(AWS_IMPORT_ERROR)

        if local_scheme:
            if local_scheme not in cls.aws_algos:
                raise ValueError(f"Unsupported scheme '{local_scheme}'")

        client = boto3.client("kms")
        request = client.get_public_key(KeyId=aws_key_id)
        key_algos = request["SigningAlgorithms"]

        if (
            request.get("KeySpec") in cls.aws_mldsa_schemes
            or "ML_DSA_SHAKE_256" in key_algos
            or local_scheme in cls.aws_mldsa_schemes.values()
        ):
            kms_pubkey = serialization.load_der_public_key(request["PublicKey"])
            actual_key = SSlibKey.from_crypto(kms_pubkey)
            expected_scheme = cls.aws_mldsa_schemes.get(request.get("KeySpec"))
            if (
                actual_key.keytype != KEY_TYPE_MLDSA
                or actual_key.scheme != expected_scheme
                or (local_scheme is not None and local_scheme != expected_scheme)
            ):
                raise KeyMismatchError(
                    "ML-DSA public key, KeySpec and requested scheme must match"
                )
            if cls.aws_algos[actual_key.scheme] not in key_algos:
                raise UnsupportedAlgorithmError(
                    f"Unsupported scheme '{actual_key.scheme}' for AWS key"
                )
            return f"{cls.SCHEME}:{aws_key_id}", actual_key

        if local_scheme:
            if cls.aws_algos[local_scheme] not in key_algos:
                raise UnsupportedAlgorithmError(
                    f"Unsupported scheme '{local_scheme}' for AWS key"
                )

        else:
            local_scheme = cls._get_default_scheme(key_algos)
            if not local_scheme:
                raise UnsupportedAlgorithmError(
                    f"Unsupported AWS key algorithms: {key_algos}"
                )

        keytype = cls._get_keytype_for_scheme(local_scheme)

        kms_pubkey = serialization.load_der_public_key(request["PublicKey"])

        public_key_pem = kms_pubkey.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        keyval = {"public": public_key_pem}
        keyid = compute_default_keyid(keytype, local_scheme, keyval)
        public_key = SSlibKey(keyid, keytype, local_scheme, keyval)
        return f"{cls.SCHEME}:{aws_key_id}", public_key

    def sign(self, payload: bytes) -> Signature:
        """Sign the payload with the AWS KMS key

        RSA and EC payloads are hashed locally. ML-DSA payloads are transformed
        with TAP 21 and sent using AWS's RAW message type. In either case, the
        original payload can exceed the AWS KMS 4096-byte message limit.

        Arguments:
            payload (bytes): The payload to be signed.

        Raises:
            BotoCoreError, ClientError: If an error occurs during the signing process.

        Returns:
            Signature: A signature object containing the key ID and the signature.
        """
        try:
            if self.public_key.keytype == KEY_TYPE_MLDSA:
                message = get_mldsa_payload(payload, 1)
                message_type = "RAW"
            else:
                hash_algorithm = self.public_key.get_hash_algorithm_name()
                hasher = hashlib.new(hash_algorithm)
                hasher.update(payload)
                message = hasher.digest()
                message_type = "DIGEST"

            sign_request = self.client.sign(
                KeyId=self.aws_key_id,
                Message=message,
                MessageType=message_type,
                SigningAlgorithm=self.aws_algo,
            )

            logger.debug("Signing response: %s", sign_request)
            response = sign_request["Signature"]
            logger.debug("Signature response: %s", response)

            return Signature(self.public_key.keyid, response.hex())
        except (BotoCoreError, ClientError) as e:
            logger.error(
                "Failed to sign using AWS KMS key ID %s: %s",
                self.aws_key_id,
                str(e),
            )
            raise e
