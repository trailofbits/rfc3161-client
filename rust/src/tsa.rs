//! Match the optional TSTInfo.tsa against the verified signer's subject names.

use std::collections::HashMap;

use asn1::SimpleAsn1Readable;
use cryptography_x509::certificate::Certificate;
use cryptography_x509::common::{AttributeTypeValue, AttributeValue};
use cryptography_x509::name::{GeneralName, NameReadable};
use cryptography_x509::oid::SUBJECT_ALTERNATIVE_NAME_OID;
use openssl::x509::X509Ref;
use pyo3::{exceptions::PyValueError, PyResult};
use stringprep::tables;
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

use crate::name::{tsa_attribute_syntax, AttributeSyntax::*};

pub(crate) fn verify_name(name: &GeneralName<'_>, signer: &X509Ref) -> PyResult<()> {
    let der = signer
        .to_der()
        .map_err(|e| PyValueError::new_err(format!("Unable to serialize pkcs7 signer: {e}")))?;
    let cert = asn1::parse_single::<Certificate>(&der)
        .map_err(|e| PyValueError::new_err(format!("Invalid signing certificate: {e}")))?;

    if let GeneralName::DirectoryName(dn) = name {
        if directory_names_match(dn.unwrap_read(), cert.subject()) {
            return Ok(());
        }
    }

    let extensions = cert
        .extensions()
        .map_err(|e| PyValueError::new_err(format!("Duplicate signer extension: {}", e.0)))?;
    if let Some(san) = extensions.get_extension(&SUBJECT_ALTERNATIVE_NAME_OID) {
        let mut names = san
            .value::<asn1::SequenceOf<GeneralName>>()
            .map_err(|e| PyValueError::new_err(format!("Invalid subject alternative name: {e}")))?;
        if names.any(|candidate| match (name, candidate) {
            (GeneralName::DirectoryName(a), GeneralName::DirectoryName(b)) => {
                directory_names_match(a.unwrap_read(), b.unwrap_read())
            }
            // OtherName equality includes both the type ID and the DER value.
            (GeneralName::OtherName(a), GeneralName::OtherName(b)) => a == &b,
            _ => false,
        }) {
            return Ok(());
        }
    }
    Err(PyValueError::new_err(
        "TSTInfo.tsa does not match a subject name of the signer.",
    ))
}

// RFC 5280 section 7.1: RDN order matters, but attributes within an RDN
// form an unordered collection. Preserve multiplicity after normalization.
fn directory_names_match(left: &NameReadable<'_>, right: &NameReadable<'_>) -> bool {
    left.len() == right.len()
        && left
            .clone()
            .zip(right.clone())
            .all(|(a, b)| matches!((rdn_key(a), rdn_key(b)), (Some(a), Some(b)) if a == b))
}

#[derive(Eq, PartialEq, Hash)]
enum Value<'a> {
    CaseIgnore(String),
    Ascii(Vec<u8>),
    Exact(AttributeValue<'a>),
}

type RdnKey<'a> = HashMap<(asn1::ObjectIdentifier, Value<'a>), usize>;

fn rdn_key<'a>(rdn: asn1::SetOf<'a, AttributeTypeValue<'a>>) -> Option<RdnKey<'a>> {
    let mut key = HashMap::new();
    for attr in rdn {
        let syntax = tsa_attribute_syntax(&attr.type_id).map(|(_, _, syntax)| syntax);
        let value = match (syntax, attr.value) {
            (Some(DirectoryString | PrintableString), AttributeValue::PrintableString(s)) => {
                Value::CaseIgnore(case_ignore_key(s.as_str())?)
            }
            (Some(DirectoryString), AttributeValue::AnyString(s))
                if s.tag() == asn1::Utf8String::TAG =>
            {
                Value::CaseIgnore(case_ignore_key(std::str::from_utf8(s.data()).ok()?)?)
            }
            (Some(Ia5String), AttributeValue::AnyString(s))
                if s.tag() == asn1::IA5String::TAG && s.data().is_ascii() =>
            {
                Value::Ascii(s.data().to_ascii_lowercase())
            }
            (_, value) => Value::Exact(value),
        };
        *key.entry((attr.type_id, value)).or_default() += 1;
    }
    Some(key)
}

// RFC 4518 sections 2.2-2.6.1. Reject unassigned characters before applying
// NFKC so later Unicode additions cannot normalize to assigned characters.
fn case_ignore_key(value: &str) -> Option<String> {
    if value.chars().any(tables::unassigned_code_point) {
        return None;
    }
    let mut chars = value
        .chars()
        .filter_map(|c| {
            if tables::x520_mapped_to_space(c) {
                Some(' ')
            } else if tables::x520_mapped_to_nothing(c)
                || tables::non_ascii_control_character(c)
                || tables::tagging_character(c)
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}')
            {
                None
            } else {
                Some(c)
            }
        })
        .flat_map(tables::case_fold_for_nfkc)
        .nfkc()
        .peekable();

    let mut key = String::new();
    let mut space = false;
    while let Some(c) = chars.next() {
        if c == '\u{fffd}'
            || tables::private_use(c)
            || tables::non_character_code_point(c)
            || tables::change_display_properties_or_deprecated(c)
            || tables::unassigned_code_point(c)
        {
            return None;
        }
        // A space immediately followed by a combining mark is significant.
        if c == ' ' && !chars.peek().is_some_and(|&next| is_combining_mark(next)) {
            space = !key.is_empty();
        } else {
            if space {
                key.push(' ');
                space = false;
            }
            key.push(c);
        }
    }
    Some(key)
}
