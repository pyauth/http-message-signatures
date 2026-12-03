from typing import Generic, TypeVar, cast

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes, PublicKeyTypes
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


_PublicKey = TypeVar("_PublicKey", bound=PublicKeyTypes)
_PrivateKey = TypeVar("_PrivateKey", bound=PrivateKeyTypes)


class PEMKeyLoader(Generic[_PublicKey, _PrivateKey]):
    def load_pem_keys(
        self,
        public_key: _PublicKey | bytes | None = None,
        private_key: _PrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.public_key: PublicKeyTypes | bytes | None = public_key
        self.private_key: PrivateKeyTypes | bytes | None = private_key
        if isinstance(public_key, bytes):
            self.public_key = load_pem_public_key(public_key)
        if isinstance(private_key, bytes):
            self.private_key = load_pem_private_key(private_key, password=password)

    # Each algorithm validates the loaded key types during initialization.
    # Signing uses the private key and verification uses the public key.
    @property
    def _signing_key(self) -> _PrivateKey:
        return cast(_PrivateKey, self.private_key)

    @property
    def _verification_key(self) -> _PublicKey:
        return cast(_PublicKey, self.public_key)


class RSA_PSS_SHA512(HTTPSignatureAlgorithm, PEMKeyLoader[rsa.RSAPublicKey, rsa.RSAPrivateKey]):
    """RSA-PSS with SHA-512. Keys may be PEM bytes or cryptography RSA key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "rsa-pss-sha512"

    def __init__(
        self,
        public_key: rsa.RSAPublicKey | bytes | None = None,
        private_key: rsa.RSAPrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.load_pem_keys(public_key=public_key, private_key=private_key, password=password)
        if self.public_key and not isinstance(self.public_key, rsa.RSAPublicKey):
            raise HTTPMessageSignaturesException("Unexpected public key type")
        if self.private_key and not isinstance(self.private_key, rsa.RSAPrivateKey):
            raise HTTPMessageSignaturesException("Unexpected private key type")
        self.padding: padding.AsymmetricPadding = padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64)
        self.hash_algorithm: hashes.HashAlgorithm = hashes.SHA512()

    def sign(self, message: bytes) -> bytes:
        return self._signing_key.sign(data=message, padding=self.padding, algorithm=self.hash_algorithm)

    def verify(self, signature: bytes, message: bytes) -> None:
        self._verification_key.verify(
            signature=signature, data=message, padding=self.padding, algorithm=self.hash_algorithm
        )


class RSA_V1_5_SHA256(RSA_PSS_SHA512):
    """RSA PKCS#1 v1.5 with SHA-256; accepts the same key arguments as RSA-PSS."""

    algorithm_id = "rsa-v1_5-sha256"

    def __init__(
        self,
        public_key: rsa.RSAPublicKey | bytes | None = None,
        private_key: rsa.RSAPrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        super().__init__(public_key=public_key, private_key=private_key, password=password)
        self.padding = padding.PKCS1v15()
        self.hash_algorithm = hashes.SHA256()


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


class _ECDSA(HTTPSignatureAlgorithm, PEMKeyLoader[ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey]):
    _curve: type[ec.EllipticCurve]
    _hash: type[hashes.HashAlgorithm]
    _coordinate_size: int

    def __init__(
        self,
        public_key: ec.EllipticCurvePublicKey | bytes | None = None,
        private_key: ec.EllipticCurvePrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.load_pem_keys(public_key=public_key, private_key=private_key, password=password)
        if self.public_key and not isinstance(self.public_key, ec.EllipticCurvePublicKey):
            raise HTTPMessageSignaturesException("Unexpected public key type")
        if self.private_key and not isinstance(self.private_key, ec.EllipticCurvePrivateKey):
            raise HTTPMessageSignaturesException("Unexpected private key type")
        if self.public_key and not isinstance(self._verification_key.curve, self._curve):
            raise HTTPMessageSignaturesException("Unexpected elliptic curve type in public key")
        if self.private_key and not isinstance(self._signing_key.curve, self._curve):
            raise HTTPMessageSignaturesException("Unexpected elliptic curve type in private key")
        self.signature_algorithm = ec.ECDSA(self._hash())

    def sign(self, message: bytes) -> bytes:
        der_sig = self._signing_key.sign(message, signature_algorithm=self.signature_algorithm)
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
        self._verification_key.verify(signature=der_sig, data=message, signature_algorithm=self.signature_algorithm)


class ECDSA_P256_SHA256(_ECDSA):
    """ECDSA P-256 with SHA-256, using PEM bytes or cryptography EC key objects.

    Signatures contain 64 bytes as defined in RFC 9421 section 3.3.4.
    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ecdsa-p256-sha256"
    _curve = ec.SECP256R1
    _hash = hashes.SHA256
    _coordinate_size = 32


class ECDSA_P384_SHA384(_ECDSA):
    """ECDSA P-384 with SHA-384, using PEM bytes or cryptography EC key objects.

    Signatures contain 96 bytes as defined in RFC 9421 section 3.3.5.
    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ecdsa-p384-sha384"
    _curve = ec.SECP384R1
    _hash = hashes.SHA384
    _coordinate_size = 48


class ED25519(HTTPSignatureAlgorithm, PEMKeyLoader[ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey]):
    """Ed25519 using PEM bytes or cryptography Ed25519 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ed25519"

    def __init__(
        self,
        public_key: ed25519.Ed25519PublicKey | bytes | None = None,
        private_key: ed25519.Ed25519PrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.load_pem_keys(public_key=public_key, private_key=private_key, password=password)
        if self.public_key and not isinstance(self.public_key, ed25519.Ed25519PublicKey):
            raise HTTPMessageSignaturesException("Unexpected public key type")
        if self.private_key and not isinstance(self.private_key, ed25519.Ed25519PrivateKey):
            raise HTTPMessageSignaturesException("Unexpected private key type")

    def sign(self, message: bytes) -> bytes:
        return self._signing_key.sign(message)

    def verify(self, signature: bytes, message: bytes) -> None:
        self._verification_key.verify(signature=signature, data=message)


class ML_DSA_44(HTTPSignatureAlgorithm, PEMKeyLoader[MLDSA44PublicKey, MLDSA44PrivateKey]):
    """ML-DSA-44 using PEM bytes or cryptography ML-DSA-44 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ml-dsa-44"

    def __init__(
        self,
        public_key: MLDSA44PublicKey | bytes | None = None,
        private_key: MLDSA44PrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.load_pem_keys(public_key=public_key, private_key=private_key, password=password)
        if self.public_key and not isinstance(self.public_key, MLDSA44PublicKey):
            raise HTTPMessageSignaturesException("Unexpected public key type")
        if self.private_key and not isinstance(self.private_key, MLDSA44PrivateKey):
            raise HTTPMessageSignaturesException("Unexpected private key type")

    def sign(self, message: bytes) -> bytes:
        return self._signing_key.sign(message)

    def verify(self, signature: bytes, message: bytes) -> None:
        self._verification_key.verify(signature=signature, data=message)


class ML_DSA_65(HTTPSignatureAlgorithm, PEMKeyLoader[MLDSA65PublicKey, MLDSA65PrivateKey]):
    """ML-DSA-65 using PEM bytes or cryptography ML-DSA-65 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ml-dsa-65"

    def __init__(
        self,
        public_key: MLDSA65PublicKey | bytes | None = None,
        private_key: MLDSA65PrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.load_pem_keys(public_key=public_key, private_key=private_key, password=password)
        if self.public_key and not isinstance(self.public_key, MLDSA65PublicKey):
            raise HTTPMessageSignaturesException("Unexpected public key type")
        if self.private_key and not isinstance(self.private_key, MLDSA65PrivateKey):
            raise HTTPMessageSignaturesException("Unexpected private key type")

    def sign(self, message: bytes) -> bytes:
        return self._signing_key.sign(message)

    def verify(self, signature: bytes, message: bytes) -> None:
        self._verification_key.verify(signature=signature, data=message)


class ML_DSA_87(HTTPSignatureAlgorithm, PEMKeyLoader[MLDSA87PublicKey, MLDSA87PrivateKey]):
    """ML-DSA-87 using PEM bytes or cryptography ML-DSA-87 key objects.

    ``password`` decrypts an encrypted PEM private key when provided.
    """

    algorithm_id = "ml-dsa-87"

    def __init__(
        self,
        public_key: MLDSA87PublicKey | bytes | None = None,
        private_key: MLDSA87PrivateKey | bytes | None = None,
        password: bytes | None = None,
    ) -> None:
        self.load_pem_keys(public_key=public_key, private_key=private_key, password=password)
        if self.public_key and not isinstance(self.public_key, MLDSA87PublicKey):
            raise HTTPMessageSignaturesException("Unexpected public key type")
        if self.private_key and not isinstance(self.private_key, MLDSA87PrivateKey):
            raise HTTPMessageSignaturesException("Unexpected private key type")

    def sign(self, message: bytes) -> bytes:
        return self._signing_key.sign(message)

    def verify(self, signature: bytes, message: bytes) -> None:
        self._verification_key.verify(signature=signature, data=message)
