"""Match a decoded TSA name to a signing certificate subject name."""

from __future__ import annotations

import stringprep
from collections import Counter
from unicodedata import ucd_3_2_0

from cryptography import x509
from cryptography.x509.name import _ASN1Type

# RFC 5280 Appendix A.1 and the description attribute from RFC 4519.
_DIRECTORY_STRING_OIDS = frozenset(
    f"2.5.4.{arc}" for arc in (3, 4, 7, 8, 10, 11, 12, 13, 41, 42, 43, 44, 65)
)
_PRINTABLE_STRING_OIDS = frozenset({"2.5.4.5", "2.5.4.6", "2.5.4.46"})


def _case_ignore_key(value: str) -> tuple[str, ...]:
    """Prepare a stored string for RFC 5280 section 7.1 caseIgnoreMatch."""
    mapped = []
    for char in value:
        category = ucd_3_2_0.category(char)
        if stringprep.in_table_b1(char) or char == "\ufffc":
            continue
        if char in "\t\n\v\f\r\x85" or category in ("Zs", "Zl", "Zp"):
            mapped.append(" ")
        elif category not in ("Cc", "Cf"):
            # An unassigned character has no Unicode 3.2 case mapping.
            mapped.append(char if category == "Cn" else stringprep.map_table_b2(char))

    normalized = ucd_3_2_0.normalize("NFKC", "".join(mapped))
    prohibited = (
        stringprep.in_table_a1,
        stringprep.in_table_c3,
        stringprep.in_table_c4,
        stringprep.in_table_c5,
        stringprep.in_table_c8,
    )
    if "\ufffd" in normalized or any(check(c) for c in normalized for check in prohibited):
        raise ValueError("Prohibited character in distinguished name")

    # For equality, runs of insignificant spaces are equivalent separators.
    # A space followed by a combining mark remains part of the value.
    parts = []
    start = 0
    for index, (char, following) in enumerate(zip(normalized, normalized[1:] + "\0")):
        if char == " " and not ucd_3_2_0.category(following).startswith("M"):
            if start < index:
                parts.append(normalized[start:index])
            start = index + 1
    if start < len(normalized):
        parts.append(normalized[start:])
    return tuple(parts)


def _attribute_key(
    attribute: x509.NameAttribute,
) -> tuple[x509.ObjectIdentifier, _ASN1Type | None, str | bytes | tuple[str, ...]]:
    """Apply the matching rule for a known attribute or preserve its encoded type."""
    oid, tag, value = attribute.oid, attribute._type, attribute.value
    if isinstance(value, str):
        if (
            oid in (x509.NameOID.DOMAIN_COMPONENT, x509.NameOID.EMAIL_ADDRESS)
            and tag == _ASN1Type.IA5String
            and value.isascii()
        ):
            return oid, tag, value.lower()
        if (
            oid.dotted_string in _DIRECTORY_STRING_OIDS
            and tag in (_ASN1Type.UTF8String, _ASN1Type.PrintableString)
        ) or (oid.dotted_string in _PRINTABLE_STRING_OIDS and tag == _ASN1Type.PrintableString):
            return oid, None, _case_ignore_key(value)
    return oid, tag, value


def _directory_names_match(left: x509.Name, right: x509.Name) -> bool:
    """Compare RDNs in sequence and attribute values within each RDN."""
    try:
        return len(left.rdns) == len(right.rdns) and all(
            Counter(map(_attribute_key, lhs)) == Counter(map(_attribute_key, rhs))
            for lhs, rhs in zip(left.rdns, right.rdns)
        )
    except ValueError:
        return False


def _tsa_matches_signer(name: x509.GeneralName, signer: x509.Certificate) -> bool:
    """Check the subject and same-form subject alternative names on the signer."""
    if isinstance(name, x509.DirectoryName) and _directory_names_match(name.value, signer.subject):
        return True

    try:
        san = signer.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False

    if isinstance(name, x509.DirectoryName):
        return any(
            _directory_names_match(name.value, dn)
            for dn in san.get_values_for_type(x509.DirectoryName)
        )

    # OtherName syntax is OID-specific. Compare the type ID and DER value.
    return isinstance(name, x509.OtherName) and name in san
