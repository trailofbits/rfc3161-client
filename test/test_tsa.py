from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.name import _ASN1Type

from rfc3161_client._tsa import _directory_names_match, _tsa_matches_signer

OTHER_NAME = x509.OtherName(x509.ObjectIdentifier("1.2.3.4"), b"\x0c\x03TSA")
ALTERNATE_NAME = x509.DirectoryName(
    x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Example Timestamp Service")])
)


@pytest.fixture
def signer() -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Example TSA")])
    key = ed25519.Ed25519PrivateKey.generate()
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2025, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.SubjectAlternativeName([ALTERNATE_NAME, OTHER_NAME]), critical=False)
        .sign(key, algorithm=None)
    )


@pytest.mark.parametrize("name", [ALTERNATE_NAME, OTHER_NAME])
def test_subject_alternative_names(name: x509.GeneralName, signer: x509.Certificate) -> None:
    assert _tsa_matches_signer(name, signer)


def test_other_name_values_match_exactly(signer: x509.Certificate) -> None:
    assert not _tsa_matches_signer(x509.OtherName(OTHER_NAME.type_id, b"\x0c\x03tsa"), signer)


def test_missing_subject_alternative_name() -> None:
    chain_path = Path(__file__).parent / "fixtures" / "test_tsa" / "ts_chain.pem"
    signer = x509.load_pem_x509_certificates(chain_path.read_bytes())[0]
    assert not _tsa_matches_signer(OTHER_NAME, signer)


def test_directory_name_comparison() -> None:
    common_name = x509.NameAttribute(x509.NameOID.COMMON_NAME, " EXAMPLE  TSA ")
    printable_name = x509.NameAttribute(
        x509.NameOID.COMMON_NAME, "Example TSA", _ASN1Type.PrintableString
    )
    domain = x509.NameAttribute(x509.NameOID.DOMAIN_COMPONENT, "example")
    other_domain = x509.NameAttribute(x509.NameOID.DOMAIN_COMPONENT, "EXAMPLE")
    organization = x509.RelativeDistinguishedName(
        [x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Example Organization")]
    )
    first = x509.RelativeDistinguishedName([common_name, domain])
    second = x509.RelativeDistinguishedName([other_domain, printable_name])
    assert _directory_names_match(
        x509.Name([first, organization]), x509.Name([second, organization])
    )
    assert not _directory_names_match(
        x509.Name([first, organization]), x509.Name([organization, second])
    )


def test_directory_name_unicode_preparation() -> None:
    left = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Öster\u00adreich\u00a0Aß")])
    right = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "o\u0308sterreich ass")])
    assert _directory_names_match(left, right)

    undefined = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Example \ufffd")])
    assert not _directory_names_match(undefined, undefined)


def test_directory_name_ignores_object_replacement_character() -> None:
    # RFC 4518 section 2.2 maps U+FFFC to nothing.
    left = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Exam\ufffcple TSA")])
    right = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Example TSA")])
    assert _directory_names_match(left, right)


def test_unfamiliar_directory_name_attribute_uses_exact_value() -> None:
    oid = x509.ObjectIdentifier("1.2.3.4")
    left = x509.Name([x509.NameAttribute(oid, "Example")])
    right = x509.Name([x509.NameAttribute(oid, "EXAMPLE")])
    assert not _directory_names_match(left, right)
