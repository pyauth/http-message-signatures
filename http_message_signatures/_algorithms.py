from typing import Generic, TypeVar

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS, AsymmetricPadding, PKCS1v15
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

from .exceptions import HTTPMessageSignaturesException


class HTTPSignatureAlgorithm:
    """Interface for explicitly configured signature algorithm implementations.

    Subclasses define ``algorithm_id`` and implement initialization, ``sign()``,
    and ``verify()``. Pass the subclass as ``signature_algorithm`` when creating
    a signer or verifier; no registration is required. The configured class is
    used regardless of whether the signature includes an ``alg`` parameter.
    When present, ``alg`` must match the class's ``algorithm_id``.
    """

    algorithm_id: str

    def __init__(self, public_key: object = None, private_key: object = None) -> None:
        raise NotImplementedError("This method must be implemented by a subclass.")

    def sign(self, message: bytes) -> bytes:
        """Return signature bytes for the supplied message bytes."""
        raise NotImplementedError("This method must be implemented by a subclass.")

    def verify(self, signature: bytes, message: bytes) -> None:
        """Return None for a valid signature or raise if verification fails."""
        raise NotImplementedError("This method must be implemented by a subclass.")


_PublicKey = TypeVar("_PublicKey")
_PrivateKey = TypeVar("_PrivateKey")


class _PEMAlgorithm(HTTPSignatureAlgorithm, Generic[_PublicKey, _PrivateKey]):
    _public_key_type: type[_PublicKey]
    _private_key_type: type[_PrivateKey]

    def __init__(
        self,
        public_key: _PublicKey | bytes | None = None,
        private_key: _PrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.load_pem_keys(public_key, private_key, password)

    def load_pem_keys(
        self,
        public_key: _PublicKey | bytes | None = None,
        private_key: _PrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        """Replace the keys with matching key objects or PEM bytes.

        An omitted key is cleared. If either key fails validation, the
        previously loaded keys remain available.
        """
        public = load_pem_public_key(public_key) if isinstance(public_key, bytes) else public_key
        private = load_pem_private_key(private_key, password) if isinstance(private_key, bytes) else private_key
        if public is not None and not isinstance(public, self._public_key_type):
            raise HTTPMessageSignaturesException("Unexpected public key type")
        if private is not None and not isinstance(private, self._private_key_type):
            raise HTTPMessageSignaturesException("Unexpected private key type")
        self._set_keys(public, private)

    def _set_keys(self, public: _PublicKey | None, private: _PrivateKey | None) -> None:
        self.public_key: _PublicKey | None = public
        self.private_key: _PrivateKey | None = private


class RSA_PSS_SHA512(_PEMAlgorithm[rsa.RSAPublicKey, rsa.RSAPrivateKey]):
    """RSA-PSS with SHA-512. Keys may be PEM bytes or cryptography RSA key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "rsa-pss-sha512"
    _public_key_type = rsa.RSAPublicKey
    _private_key_type = rsa.RSAPrivateKey
    padding: AsymmetricPadding = PSS(mgf=MGF1(hashes.SHA512()), salt_length=64)
    hash_algorithm: hashes.HashAlgorithm = hashes.SHA512()

    def sign(self, message: bytes) -> bytes:
        if self.private_key is None:
            raise HTTPMessageSignaturesException("A private key is required for signing")
        return self.private_key.sign(data=message, padding=self.padding, algorithm=self.hash_algorithm)

    def verify(self, signature: bytes, message: bytes) -> None:
        if self.public_key is None:
            raise HTTPMessageSignaturesException("A public key is required for verification")
        self.public_key.verify(signature=signature, data=message, padding=self.padding, algorithm=self.hash_algorithm)


class RSA_V1_5_SHA256(RSA_PSS_SHA512):
    """RSA PKCS#1 v1.5 with SHA-256; accepts the same key arguments as RSA-PSS."""

    algorithm_id = "rsa-v1_5-sha256"
    padding = PKCS1v15()
    hash_algorithm = hashes.SHA256()


class HMAC_SHA256(HTTPSignatureAlgorithm):
    """HMAC with SHA-256 using secret bytes.

    Supply ``shared_secret``, ``public_key``, or ``private_key``. At least one is
    required, and all supplied values must agree. The key resolver integration
    uses ``private_key`` for signing and ``public_key`` for verification.
    """

    algorithm_id = "hmac-sha256"

    def __init__(
        self,
        public_key: bytes | None = None,
        private_key: bytes | None = None,
        shared_secret: bytes | None = None,
    ) -> None:
        keys = [key for key in (public_key, private_key, shared_secret) if key is not None]
        if not keys:
            raise HTTPMessageSignaturesException("An HMAC key must be supplied")
        if any(key != keys[0] for key in keys[1:]):
            raise HTTPMessageSignaturesException("HMAC public key, private key, and shared secret must be the same")
        self.shared_secret = keys[0]
        self.hash_algorithm = hashes.SHA256()

    def sign(self, message: bytes) -> bytes:
        hasher = hmac.HMAC(self.shared_secret, algorithm=self.hash_algorithm)
        hasher.update(message)
        return hasher.finalize()

    def verify(self, signature: bytes, message: bytes) -> None:
        hasher = hmac.HMAC(self.shared_secret, algorithm=self.hash_algorithm)
        hasher.update(message)
        hasher.verify(signature)


class _ECDSA(_PEMAlgorithm[ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey]):
    _public_key_type = ec.EllipticCurvePublicKey
    _private_key_type = ec.EllipticCurvePrivateKey
    _curve: type[ec.EllipticCurve]
    signature_algorithm: ec.ECDSA
    _coordinate_size: int

    def _set_keys(self, public: ec.EllipticCurvePublicKey | None, private: ec.EllipticCurvePrivateKey | None) -> None:
        if public is not None and not isinstance(public.curve, self._curve):
            raise HTTPMessageSignaturesException("Unexpected elliptic curve type in public key")
        if private is not None and not isinstance(private.curve, self._curve):
            raise HTTPMessageSignaturesException("Unexpected elliptic curve type in private key")
        super()._set_keys(public, private)

    def sign(self, message: bytes) -> bytes:
        if self.private_key is None:
            raise HTTPMessageSignaturesException("A private key is required for signing")
        der_sig = self.private_key.sign(message, signature_algorithm=self.signature_algorithm)
        return self.signature_from_der(der_sig)

    @classmethod
    def signature_from_der(cls, signature: bytes) -> bytes:
        """Convert a DER-encoded ECDSA signature to RFC 9421 signature bytes.

        Returns the concatenation of unsigned, big-endian ``r`` and ``s``, each
        padded to 32 bytes for P-256 or 48 bytes for P-384. Use this for a remote
        signer's DER output before calling ``HTTPMessageSigner.apply()``.
        Malformed DER or integers that do not fit raise
        :class:`~http_message_signatures.HTTPMessageSignaturesException`.
        Conversion does not verify the signature or the signer's choice of curve.
        """
        try:
            r, s = decode_dss_signature(signature)
            return r.to_bytes(cls._coordinate_size, byteorder="big") + s.to_bytes(cls._coordinate_size, byteorder="big")
        except (ValueError, TypeError, OverflowError) as e:
            raise HTTPMessageSignaturesException(f"Invalid DER-encoded {cls.algorithm_id} signature") from e

    def verify(self, signature: bytes, message: bytes) -> None:
        if len(signature) != 2 * self._coordinate_size:
            raise HTTPMessageSignaturesException("Unexpected signature length")
        r = int.from_bytes(signature[: self._coordinate_size], byteorder="big")
        s = int.from_bytes(signature[self._coordinate_size :], byteorder="big")
        der_sig = encode_dss_signature(r, s)
        if self.public_key is None:
            raise HTTPMessageSignaturesException("A public key is required for verification")
        self.public_key.verify(signature=der_sig, data=message, signature_algorithm=self.signature_algorithm)


class ECDSA_P256_SHA256(_ECDSA):
    """ECDSA P-256 with SHA-256, using PEM bytes or cryptography EC key objects.

    Signatures contain 64 bytes as defined in RFC 9421 section 3.3.4.
    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ecdsa-p256-sha256"
    _curve = ec.SECP256R1
    signature_algorithm = ec.ECDSA(hashes.SHA256())
    _coordinate_size = 32


class ECDSA_P384_SHA384(_ECDSA):
    """ECDSA P-384 with SHA-384, using PEM bytes or cryptography EC key objects.

    Signatures contain 96 bytes as defined in RFC 9421 section 3.3.5.
    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ecdsa-p384-sha384"
    _curve = ec.SECP384R1
    signature_algorithm = ec.ECDSA(hashes.SHA384())
    _coordinate_size = 48


_MessagePublicKey = TypeVar(
    "_MessagePublicKey", ed25519.Ed25519PublicKey, MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey
)
_MessagePrivateKey = TypeVar(
    "_MessagePrivateKey", ed25519.Ed25519PrivateKey, MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey
)


class _MessageSignature(_PEMAlgorithm[_MessagePublicKey, _MessagePrivateKey]):
    """Keys implementing sign(message) and verify(signature, message) directly."""

    def sign(self, message: bytes) -> bytes:
        if self.private_key is None:
            raise HTTPMessageSignaturesException("A private key is required for signing")
        return self.private_key.sign(message)

    def verify(self, signature: bytes, message: bytes) -> None:
        if self.public_key is None:
            raise HTTPMessageSignaturesException("A public key is required for verification")
        self.public_key.verify(signature=signature, data=message)


class ED25519(_MessageSignature[ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey]):
    """Ed25519 using PEM bytes or cryptography Ed25519 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ed25519"
    _public_key_type = ed25519.Ed25519PublicKey
    _private_key_type = ed25519.Ed25519PrivateKey


class ML_DSA_44(_MessageSignature[MLDSA44PublicKey, MLDSA44PrivateKey]):
    """ML-DSA-44 using PEM bytes or cryptography ML-DSA-44 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ml-dsa-44"
    _public_key_type = MLDSA44PublicKey
    _private_key_type = MLDSA44PrivateKey


class ML_DSA_65(_MessageSignature[MLDSA65PublicKey, MLDSA65PrivateKey]):
    """ML-DSA-65 using PEM bytes or cryptography ML-DSA-65 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ml-dsa-65"
    _public_key_type = MLDSA65PublicKey
    _private_key_type = MLDSA65PrivateKey


class ML_DSA_87(_MessageSignature[MLDSA87PublicKey, MLDSA87PrivateKey]):
    """ML-DSA-87 using PEM bytes or cryptography ML-DSA-87 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ml-dsa-87"
    _public_key_type = MLDSA87PublicKey
    _private_key_type = MLDSA87PrivateKey
