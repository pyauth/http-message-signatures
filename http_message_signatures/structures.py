import re
from collections import OrderedDict
from collections.abc import Iterator, Mapping, MutableMapping
from dataclasses import dataclass
from typing import Any, NamedTuple

from .algorithms import HTTPSignatureAlgorithm
from .exceptions import HTTPMessageSignaturesException


@dataclass(frozen=True)
class PreparedSignature:
    """Immutable signing input returned by ``HTTPMessageSigner.prepare()``.

    :ivar signature_base: ASCII bytes to pass to the signing algorithm, without
        additional encoding or an added newline.
    :ivar signature_params: Serialized ``@signature-params`` value, including the
        covered component list and signed metadata.
    :ivar label: Signature dictionary label (not covered by the signature).
    :ivar algorithm_id: Configured algorithm ID, retained even when ``alg`` is omitted.

    Retain this object until applying the corresponding signature. It contains
    covered message values, which may be sensitive. Immutability prevents
    accidental edits; it does not authenticate data sent through a queue or service.
    """

    signature_base: bytes
    signature_params: str
    label: str
    algorithm_id: str


class VerifyResult(NamedTuple):
    """A verified signature and the values it covers.

    :ivar label: Signature dictionary label (not covered by the signature).
    :ivar algorithm: Algorithm class used for verification.
    :ivar covered_components: Serialized component identifiers mapped to signed
        values, including the generated ``\"@signature-params\"`` entry.
    :ivar parameters: Signed signature metadata, such as ``keyid`` and ``created``.
    :ivar body: Content bytes that the verifier validated against a signed digest,
        before decoding; otherwise ``None``.
    :ivar nonce: Signed nonce, or ``None`` when omitted.

    Pass results returned by ``verify()`` to ``verify_body()`` without rebuilding
    or changing their covered components; staged body verification uses state
    captured with the signed headers.
    """

    label: str
    algorithm: type[HTTPSignatureAlgorithm]
    covered_components: dict[str, str]
    parameters: dict[str, int | str]
    body: bytes | None
    nonce: str | None


class _VerifiedComponentState(NamedTuple):
    signed_values: tuple[tuple[str, str], ...]
    identities: frozenset[tuple[Any, frozenset[tuple[str, Any]]]]
    digest_components: tuple[tuple[str, str | None], ...]
    content_digest_present: bool


class _VerifiedComponents(dict[str, str]):
    """Signed values and captured decisions retained for staged body verification."""

    __slots__ = ("__state",)

    def __init__(
        self,
        values: Mapping[str, str],
        *,
        identities: frozenset[tuple[Any, frozenset[tuple[str, Any]]]],
        digest_components: tuple[tuple[str, str | None], ...],
        content_digest_present: bool,
    ) -> None:
        super().__init__(values)
        self.__state = _VerifiedComponentState(
            tuple(self.items()), identities, digest_components, content_digest_present
        )

    @property
    def _state(self) -> _VerifiedComponentState:
        return self.__state

    def _check_unchanged(self) -> None:
        if tuple(self.items()) != self.__state.signed_values:
            raise HTTPMessageSignaturesException("Verified covered components changed after verification")


def normalize_header_value(value: str) -> str:
    # RFC 9421 section 2.1: unfold obsolete HTTP/1.1 line folding and trim OWS.
    # Bare CR/LF are not folds and must remain visible to validation.
    if "\r\n" not in value:
        return value.strip(" \t")
    # Only try preceding OWS at the start of a whitespace run, avoiding
    # quadratic retries. CRLF can still match after a previous fold's RWS.
    return re.sub(r"(?:(?<![ \t])[ \t]+)?\r\n[ \t]+", " ", value).strip(" \t")


class CaseInsensitiveDict(MutableMapping[str, Any]):
    """
    A copy of requests.structures.CaseInsensitiveDict.
    """

    def __init__(self, data: Any = None, **kwargs: object) -> None:
        self._store: OrderedDict[str, tuple[str, object]] = OrderedDict()
        if data is None:
            data = {}
        self.update(data, **kwargs)

    def __setitem__(self, key: str, value: object) -> None:
        # Use the lowercased key for lookups, but store the actual
        # key alongside the value.
        self._store[key.lower()] = (key, value)

    def __getitem__(self, key: str) -> Any:
        return self._store[key.lower()][1]

    def __delitem__(self, key: str) -> None:
        del self._store[key.lower()]

    def __iter__(self) -> Iterator[str]:
        return (casedkey for casedkey, mappedvalue in self._store.values())

    def __len__(self) -> int:
        return len(self._store)

    def lower_items(self) -> Iterator[tuple[str, object]]:
        """Like iteritems(), but with all lowercase keys."""
        return ((lowerkey, keyval[1]) for (lowerkey, keyval) in self._store.items())

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            other = CaseInsensitiveDict(other)
        else:
            return NotImplemented
        # Compare insensitively
        return dict(self.lower_items()) == dict(other.lower_items())

    # Copy is required
    def copy(self) -> "CaseInsensitiveDict":
        return CaseInsensitiveDict(self._store.values())

    def __repr__(self) -> str:
        return str(dict(self.items()))


def get_header_field_lines(headers: Any) -> CaseInsensitiveDict:
    """Group normalized field lines without losing their boundaries or wire order."""
    fields = CaseInsensitiveDict()
    for name, value in headers.items():
        value = normalize_header_value(value)
        if name in fields:
            fields[name].append(value)
        else:
            fields[name] = [value]
    return fields


def get_header_fields(headers: Any) -> CaseInsensitiveDict:
    """Combine all field lines exposed by items(), preserving their wire order."""
    return CaseInsensitiveDict((name, ", ".join(values)) for name, values in get_header_field_lines(headers).items())
