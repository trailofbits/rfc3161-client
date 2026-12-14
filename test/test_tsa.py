from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

import pytest
from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.name import _ASN1Type

from rfc3161_client._rust import verify

from .common import SHA256_OID

GEN_TIME = datetime(2024, 6, 1, tzinfo=timezone.utc)
OTHER_NAME = x509.OtherName(x509.ObjectIdentifier("1.2.3.4"), b"\x0c\x03TSA")


def directory_name(value: str) -> x509.DirectoryName:
    return x509.DirectoryName(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)]))


ALTERNATE_NAME = directory_name("Example Timestamp Service")


@asn1.sequence
class MessageImprint:
    algorithm: list[x509.ObjectIdentifier]
    digest: bytes


@asn1.sequence
class TSTInfo:
    version: int
    policy: x509.ObjectIdentifier
    message_imprint: MessageImprint
    serial_number: int
    gen_time: asn1.GeneralizedTime
    tsa: Annotated[asn1.TLV, asn1.Explicit(0)]


def verify_name(
    name: x509.GeneralName,
    subject: x509.Name,
    alternatives: tuple[x509.GeneralName, ...] = (),
    *,
    extra_trust: tuple[x509.Certificate, ...] = (),
) -> None:
    """Sign a TSTInfo with the given name and verify it through the Rust binding."""
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2024, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2025, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.TIME_STAMPING]), True)
    )
    if alternatives:
        builder = builder.add_extension(x509.SubjectAlternativeName(alternatives), False)
    signer = builder.sign(key, hashes.SHA256())

    # SubjectAlternativeName encodes a SEQUENCE OF GeneralName.
    names = x509.SubjectAlternativeName([name]).public_bytes()
    info = TSTInfo(
        version=1,
        policy=x509.ObjectIdentifier("1.2.3"),
        message_imprint=MessageImprint(algorithm=[SHA256_OID], digest=bytes(32)),
        serial_number=1,
        gen_time=asn1.GeneralizedTime(GEN_TIME),
        tsa=asn1.decode_der(list[asn1.TLV], names)[0],
    )
    token = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(asn1.encode_der(info))
        .add_signer(signer, key, hashes.SHA256())
        .sign(Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    trusted = [cert.public_bytes(Encoding.DER) for cert in (*extra_trust, signer)]
    assert verify.pkcs7_verify(token, GEN_TIME, trusted) is None


@pytest.mark.parametrize("name", [ALTERNATE_NAME, OTHER_NAME])
def test_subject_alternative_names(name: x509.GeneralName) -> None:
    verify_name(name, directory_name("Example TSA").value, (ALTERNATE_NAME, OTHER_NAME))


@pytest.mark.parametrize(
    "name",
    [
        directory_name("Another TSA"),
        x509.OtherName(OTHER_NAME.type_id, b"\x0c\x03tsa"),
        x509.OtherName(x509.ObjectIdentifier("1.2.3.5"), OTHER_NAME.value),
    ],
)
def test_nonmatching_tsa_name(name: x509.GeneralName) -> None:
    with pytest.raises(ValueError, match=r"TSTInfo\.tsa does not match"):
        verify_name(name, directory_name("Example TSA").value, (ALTERNATE_NAME, OTHER_NAME))


def test_missing_subject_alternative_name() -> None:
    with pytest.raises(ValueError, match=r"TSTInfo\.tsa does not match"):
        verify_name(OTHER_NAME, directory_name("Example TSA").value)


def test_tsa_name_matching_only_another_trusted_certificate() -> None:
    chain = Path(__file__).parent / "fixtures" / "test_tsa" / "ts_chain.pem"
    other = x509.load_pem_x509_certificates(chain.read_bytes())[0]
    with pytest.raises(ValueError, match=r"TSTInfo\.tsa does not match"):
        verify_name(
            x509.DirectoryName(other.subject),
            directory_name("Example TSA").value,
            extra_trust=(other,),
        )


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
    name = x509.DirectoryName(x509.Name([first, organization]))
    verify_name(name, x509.Name([second, organization]))
    with pytest.raises(ValueError, match=r"TSTInfo\.tsa does not match"):
        verify_name(name, x509.Name([organization, second]))


def test_directory_name_unicode_preparation() -> None:
    verify_name(
        directory_name("Öster\u00adreich\u00a0Aß"), directory_name("o\u0308sterreich ass").value
    )
    verify_name(directory_name("Exam\ufffcple TSA"), directory_name("Example TSA").value)
    undefined = directory_name("Example \ufffd")
    with pytest.raises(ValueError, match=r"TSTInfo\.tsa does not match"):
        verify_name(undefined, undefined.value)


def test_unfamiliar_directory_name_attribute_uses_exact_value() -> None:
    oid = x509.ObjectIdentifier("1.2.3.4")
    left = x509.Name([x509.NameAttribute(oid, "Example")])
    right = x509.Name([x509.NameAttribute(oid, "EXAMPLE")])
    with pytest.raises(ValueError, match=r"TSTInfo\.tsa does not match"):
        verify_name(x509.DirectoryName(left), right)
