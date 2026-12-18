"""Hardware Security Module (HSM) Signer

Uses python-pkcs11 API to create signatures with HSMs (e.g. YubiKey) and to export
the related public keys.

"""

from __future__ import annotations

import binascii
import hashlib
import os
from urllib import parse

from securesystemslib.exceptions import UnsupportedLibraryError
from securesystemslib.signer._constants import ECDSA_SHA2_NISTP256, ECDSA_SHA2_NISTP384
from securesystemslib.signer._key import Key, SSlibKey
from securesystemslib.signer._signature import Signature
from securesystemslib.signer._signer import SecretsHandler, Signer

CRYPTO_IMPORT_ERROR = None
try:
    from cryptography.hazmat.primitives.asymmetric.ec import (
        SECP256R1,
        SECP384R1,
        EllipticCurvePublicKey,
    )
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    _SCHEME_FOR_CURVE = {
        SECP256R1: ECDSA_SHA2_NISTP256,
        SECP384R1: ECDSA_SHA2_NISTP384,
    }

except ImportError:
    CRYPTO_IMPORT_ERROR = "'cryptography' required"

PKCS11_IMPORT_ERROR = None
try:
    import pkcs11
    import pkcs11.util.ec
    from pkcs11.exceptions import (
        MultipleObjectsReturned,
        NoSuchKey,
        PKCS11Error,
    )
except ImportError:
    PKCS11_IMPORT_ERROR = "'python-pkcs11' required"


class HSMSigner(Signer):
    """Hardware Security Key Signer.

    HSMSigner uses PKCS#11 API to sign with hardware security keys like YubiKeys.
    It Supports signing schemes ECDSA_SHA2_NISTP256 and ECDSA_SHA2_NISTP384.

    The environment variable ``PYKCS11LIB`` must be set to the path of the PKCS#11
    shared library module for the hardware token (for example,
    ``/usr/lib/x86_64-linux-gnu/libykcs11.so`` or
    ``/usr/local/lib/libykcs11.dylib``).

    The private key URI scheme is: ``hsm:[<KEYID>][?label=<LABEL>]`` where both KEYID
    and LABEL are optional. Example URIs:

    * ``hsm:``:
      Sign with a key with default keyid 2 (PIV digital signature slot 9c) on the
      only token/smartcard available.
    * ``hsm:2?label=YubiKey+PIV+%2315835999``:
      Sign with key with keyid 2 (PIV slot 9c) on a token with label
      "YubiKey+PIV+%2315835999".

    Requires environment variable ``PYKCS11LIB`` to contain path to PKCS#11 module.

    Usage::

        # Store public key and URI for your HSM device for later use. By default
        # slot 9c is selected.
        uri, pubkey = HSMSigner.import_()

        # Later, use the uri and pubkey to sign (providing PIN via SecretsHandler)
        def pin_handler(secret: str) -> str:
            return getpass(f"Enter {secret}: ")

        signer = Signer.from_priv_key_uri(uri, pubkey, pin_handler)
        sig = signer.sign(b"DATA")
        pubkey.verify_signature(sig, b"DATA")
    """

    SCHEME_KEYID = 2
    SCHEME = "hsm"
    SECRETS_HANDLER_MSG = "pin"

    def __init__(
        self,
        hsm_keyid: int,
        public_key: SSlibKey,
        pin_handler: SecretsHandler,
        token_label: str | None = None,
    ):
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        if PKCS11_IMPORT_ERROR:
            raise UnsupportedLibraryError(PKCS11_IMPORT_ERROR)

        if public_key.scheme not in [ECDSA_SHA2_NISTP256, ECDSA_SHA2_NISTP384]:
            raise ValueError(f"unsupported scheme {public_key.scheme}")

        self.hsm_keyid = hsm_keyid
        self.token_label = token_label
        self._public_key = public_key
        self.pin_handler = pin_handler

    @property
    def public_key(self) -> SSlibKey:
        return self._public_key

    @staticmethod
    def _find_tokens(token_label: str | None = None) -> list[pkcs11.Token]:
        """Return all initialized PKCS#11 tokens that match token_label."""
        lib_path = os.environ.get("PYKCS11LIB")
        if not lib_path:
            raise ValueError("PYKCS11LIB environment variable must be set")
        lib = pkcs11.lib(lib_path)
        tokens = list(
            lib.get_tokens(
                token_label=token_label,
                token_flags=pkcs11.TokenFlag.TOKEN_INITIALIZED,
            )
        )
        if not tokens:
            if token_label:
                available = [
                    t.label
                    for t in lib.get_tokens(
                        token_flags=pkcs11.TokenFlag.TOKEN_INITIALIZED
                    )
                    if t.label
                ]
                found_str = f" (found: {', '.join(available)})" if available else ""
                raise ValueError(
                    f"No PKCS#11 token found for label {token_label}{found_str}"
                )
            raise ValueError("No PKCS#11 token found")
        return tokens

    @classmethod
    def _find_token(cls, token_label: str | None = None) -> pkcs11.Token:
        """Return the single PKCS#11 token that matches token_label."""
        tokens = cls._find_tokens(token_label)
        if len(tokens) > 1:
            label_str = f" for label {token_label}" if token_label else ""
            labels = [t.label for t in tokens if t.label]
            found_str = f" ({', '.join(labels)})" if labels else ""
            raise ValueError(f"Multiple PKCS#11 tokens found{label_str}{found_str}")
        return tokens[0]

    @classmethod
    def _secret_msg(cls, token: pkcs11.Token) -> str:
        if token.label:
            return f"{cls.SECRETS_HANDLER_MSG} for {token.label}"
        return cls.SECRETS_HANDLER_MSG

    @classmethod
    def _build_uri(cls, hsm_keyid: int, token_label: str | None) -> str:
        uri = f"{cls.SCHEME}:{hsm_keyid}"
        if token_label:
            uri = f"{uri}?{parse.urlencode({'label': token_label})}"
        return uri

    @staticmethod
    def _find_pub_keys(
        session: pkcs11.Session,
    ) -> list[tuple[int, EllipticCurvePublicKey]]:
        """Find all supported ECDSA public keys on an HSM session."""
        objs = session.get_objects(
            {
                pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PUBLIC_KEY,
                pkcs11.Attribute.KEY_TYPE: pkcs11.KeyType.EC,
            }
        )

        keys_by_id: dict[int, list[EllipticCurvePublicKey | None]] = {}
        for pkcs11_key in objs:
            if not isinstance(pkcs11_key, pkcs11.PublicKey):
                continue
            try:
                id_bytes = pkcs11_key[pkcs11.Attribute.ID]
            except PKCS11Error:
                continue
            if not id_bytes:
                continue
            hsm_keyid = int.from_bytes(id_bytes, "big")
            if pkcs11.util.biginteger(hsm_keyid) != id_bytes:
                continue

            key: EllipticCurvePublicKey | None = None
            try:
                loaded = load_der_public_key(
                    pkcs11.util.ec.encode_ec_public_key(pkcs11_key)
                )
                if (
                    isinstance(loaded, EllipticCurvePublicKey)
                    and type(loaded.curve) in _SCHEME_FOR_CURVE
                ):
                    key = loaded
            except (PKCS11Error, ValueError, AssertionError):
                pass

            keys_by_id.setdefault(hsm_keyid, []).append(key)

        # Skip ambiguous duplicate keyids that sign() could not disambiguate
        return [
            (hsm_keyid, pubkeys[0])
            for hsm_keyid, pubkeys in sorted(keys_by_id.items())
            if len(pubkeys) == 1 and pubkeys[0] is not None
        ]

    @staticmethod
    def _find_pub_key(session: pkcs11.Session, keyid: int) -> EllipticCurvePublicKey:
        """Find ecdsa public key on HSM, return corresponding `cryptography` EC key."""
        id_bytes = pkcs11.util.biginteger(keyid)
        object_class = pkcs11.ObjectClass.PUBLIC_KEY
        try:
            pkcs11_key = session.get_key(object_class, pkcs11.KeyType.EC, id=id_bytes)
        except NoSuchKey:
            raise ValueError("could not find ECDSA key on the PKCS#11 token")
        except MultipleObjectsReturned:
            raise ValueError("found multiple ECDSA keys on the PKCS#11 token")

        if not isinstance(pkcs11_key, pkcs11.PublicKey):
            raise AssertionError("PKCS key is not a public key")
        key = load_der_public_key(pkcs11.util.ec.encode_ec_public_key(pkcs11_key))
        if not isinstance(key, EllipticCurvePublicKey):
            raise AssertionError("PKCS key is not an EC key")
        return key

    @staticmethod
    def _find_signing_key(session: pkcs11.Session, keyid: int) -> pkcs11.SignMixin:
        """Find ecdsa signing key on HSM."""
        id_bytes = pkcs11.util.biginteger(keyid)
        object_class = pkcs11.ObjectClass.PRIVATE_KEY
        try:
            pkcs11_key = session.get_key(object_class, pkcs11.KeyType.EC, id=id_bytes)
        except NoSuchKey:
            raise ValueError("could not find ECDSA private key on the PKCS#11 token")
        except MultipleObjectsReturned:
            raise ValueError("found multiple ECDSA private keys on the PKCS#11 token")
        if not isinstance(pkcs11_key, pkcs11.SignMixin):
            raise AssertionError("Found private key cannot be used for signing")
        return pkcs11_key

    @classmethod
    def import_(
        cls,
        hsm_keyid: int | None = None,
        token_label: str | None = None,
        secrets_handler: SecretsHandler | None = None,
    ) -> tuple[str, SSlibKey]:
        """Import public key and signer details from HSM.

        Either only one cryptographic token must be present when importing or a
        token_label that matches a single token must be provided.

        import_() should be called once and the returned URI and public
        key should be stored for later use.

        Arguments:
            hsm_keyid: Key identifier on the token.
                Default is 2 (meaning PIV key slot 9c).
            token_label: Token label to filter the correct cryptographic token.
                If no label is provided one is built from the token found.
            secrets_handler: Will be called if reading the public key requires PIN.

        Raises:
            UnsupportedLibraryError: ``python-pkcs11`` and ``cryptography``
                libraries not found.
            ValueError: A matching HSM device or key could not be found.
        """
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        if PKCS11_IMPORT_ERROR:
            raise UnsupportedLibraryError(PKCS11_IMPORT_ERROR)

        hsm_keyid = hsm_keyid if hsm_keyid is not None else cls.SCHEME_KEYID
        token = cls._find_token(token_label)
        uri = cls._build_uri(hsm_keyid, token.label)

        try:
            with token.open() as session:
                pubkey = cls._find_pub_key(session, hsm_keyid)
        except ValueError:
            # key not found while unauthenticated: it may be set to CKA_PRIVATE
            if secrets_handler is None:
                raise ValueError(
                    "No keys found unauthenticated and no secrets handler provided"
                )
            pin = secrets_handler(cls._secret_msg(token))
            with token.open(user_pin=pin) as session:
                pubkey = cls._find_pub_key(session, hsm_keyid)

        if type(pubkey.curve) not in _SCHEME_FOR_CURVE:
            raise ValueError(f"{pubkey.curve.name} is not a supported EC curve")

        scheme = _SCHEME_FOR_CURVE[type(pubkey.curve)]
        key = SSlibKey.from_crypto(pubkey, scheme=scheme)
        return uri, key

    @classmethod
    def import_all(
        cls,
        token_label: str | None = None,
        secrets_handler: SecretsHandler | None = None,
    ) -> list[tuple[str, SSlibKey]]:
        """Import all supported public keys and signer URIs from HSM token(s).

        Searches all initialized PKCS#11 tokens (or those matching ``token_label``)
        and returns ``(uri, public_key)`` pairs for every supported ECDSA key
        (NIST P-256 and P-384) with an unambiguous integer key ID.

        Arguments:
            token_label: Token label to filter cryptographic tokens. If ``None``,
                all initialized tokens are searched.
            secrets_handler: Optional callback returning token PIN. If provided,
                sessions are authenticated so keys marked ``CKA_PRIVATE`` are
                also returned.

        Raises:
            UnsupportedLibraryError: ``python-pkcs11`` and ``cryptography``
                libraries not found.
            ValueError: ``PYKCS11LIB`` is unset or no matching HSM token was found.
        """
        if CRYPTO_IMPORT_ERROR:
            raise UnsupportedLibraryError(CRYPTO_IMPORT_ERROR)

        if PKCS11_IMPORT_ERROR:
            raise UnsupportedLibraryError(PKCS11_IMPORT_ERROR)

        results: list[tuple[str, SSlibKey]] = []
        for token in cls._find_tokens(token_label):
            user_pin = None
            if secrets_handler is not None:
                user_pin = secrets_handler(cls._secret_msg(token))
            with token.open(user_pin=user_pin) as session:
                for hsm_keyid, pubkey in cls._find_pub_keys(session):
                    uri = cls._build_uri(hsm_keyid, token.label)
                    scheme = _SCHEME_FOR_CURVE[type(pubkey.curve)]
                    key = SSlibKey.from_crypto(pubkey, scheme=scheme)
                    results.append((uri, key))
        return results

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler: SecretsHandler | None = None,
    ) -> HSMSigner:
        if not isinstance(public_key, SSlibKey):
            raise ValueError(f"expected SSlibKey for {priv_key_uri}")

        uri = parse.urlparse(priv_key_uri)

        if uri.scheme != cls.SCHEME:
            raise ValueError(f"HSMSigner does not support {priv_key_uri}")

        keyid = int(uri.path) if uri.path else cls.SCHEME_KEYID
        token_label = dict(parse.parse_qsl(uri.query)).get("label")

        if secrets_handler is None:
            raise ValueError("HSMSigner requires a secrets handler")

        return cls(keyid, public_key, secrets_handler, token_label)

    def sign(self, payload: bytes) -> Signature:
        """Signs payload with Hardware Security Module (HSM).

        Arguments:
            payload: bytes to be signed.

        Raises:
            ValueError: No compatible key for ``hsm_keyid`` found on HSM.

        Returns:
            Signature.
        """

        hasher = hashlib.new(name=f"sha{self.public_key.scheme[-3:]}")
        hasher.update(payload)

        token = self._find_token(self.token_label)
        pin = self.pin_handler(self._secret_msg(token))

        with token.open(user_pin=pin) as session:
            key = self._find_signing_key(session, self.hsm_keyid)
            signature = key.sign(hasher.digest(), mechanism=pkcs11.Mechanism.ECDSA)

        # Convert the PKCS#11 raw signature to ASN.1 DER
        asn_sig = pkcs11.util.ec.encode_ecdsa_signature(signature)
        hex_asn_sig = binascii.hexlify(asn_sig).decode("ascii")

        return Signature(self.public_key.keyid, hex_asn_sig)
