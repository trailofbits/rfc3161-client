use asn1::SimpleAsn1Readable;
use cryptography_x509::common::{AttributeTypeValue, AttributeValue};
use cryptography_x509::name::GeneralName;
use pyo3::types::IntoPyDict;
use pyo3::types::{PyAnyMethods, PyListMethods};

fn parse_name_attribute<'p>(
    py: pyo3::Python<'p>,
    attribute: cryptography_x509::common::AttributeTypeValue<'_>,
) -> pyo3::PyResult<pyo3::Bound<'p, pyo3::PyAny>> {
    let oid = crate::util::oid_to_py_oid(py, &attribute.type_id)?;
    let tag_val = attribute.value.tag().as_u8().ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err(
            "Long-form tags are not supported in NameAttribute values",
        )
    })?;
    let py_tag = crate::util::ASN1_TYPE_TO_ENUM.get(py)?.get_item(tag_val)?;
    let py_data = match &attribute.value {
        cryptography_x509::common::AttributeValue::AnyString(s) => {
            if s.tag() == asn1::BitString::TAG {
                pyo3::types::PyBytes::new(py, s.data()).into_any()
            } else {
                let parsed = std::str::from_utf8(s.data()).map_err(|_| {
                    pyo3::exceptions::PyValueError::new_err("Parsing error in ASN1")
                })?;
                pyo3::types::PyString::new(py, parsed).into_any()
            }
        }
        cryptography_x509::common::AttributeValue::PrintableString(printable_string) => {
            pyo3::types::PyString::new(py, printable_string.as_str()).into_any()
        }
        cryptography_x509::common::AttributeValue::UniversalString(universal_string) => {
            let py_bytes = pyo3::types::PyBytes::new(py, universal_string.as_utf32_be_bytes());
            py_bytes.call_method1(pyo3::intern!(py, "decode"), ("utf_32_be",))?
        }
        cryptography_x509::common::AttributeValue::BmpString(bmp_string) => {
            let py_bytes = pyo3::types::PyBytes::new(py, bmp_string.as_utf16_be_bytes());
            py_bytes.call_method1(pyo3::intern!(py, "decode"), ("utf_16_be",))?
        }
    };
    let kwargs = [(pyo3::intern!(py, "_validate"), false)].into_py_dict(py)?;
    //.map_err(|_| pyo3::exceptions::PyValueError::new_err("Unable to parse argument"))?;
    let o = crate::util::NAME_ATTRIBUTE.get(py)?;
    Ok(o.call((oid, py_data, py_tag), Some(&kwargs))?)
}

pub(crate) fn parse_rdn<'a>(
    py: pyo3::Python<'a>,
    rdn: &asn1::SetOf<'a, cryptography_x509::common::AttributeTypeValue<'a>>,
) -> pyo3::PyResult<pyo3::Bound<'a, pyo3::PyAny>> {
    let py_attrs = pyo3::types::PyList::empty(py);
    for attribute in rdn.clone() {
        let na = parse_name_attribute(py, attribute)?;
        py_attrs.append(na)?;
    }
    Ok(crate::util::RELATIVE_DISTINGUISHED_NAME
        .get(py)?
        .call1((py_attrs,))?)
}

pub(crate) fn parse_name<'p>(
    py: pyo3::Python<'p>,
    name: &cryptography_x509::name::NameReadable<'_>,
) -> pyo3::PyResult<pyo3::Bound<'p, pyo3::PyAny>> {
    let py_rdns = pyo3::types::PyList::empty(py);
    for rdn in name.clone() {
        let py_rdn = parse_rdn(py, &rdn)?;
        py_rdns.append(py_rdn)?;
    }
    Ok(crate::util::NAME.get(py)?.call1((py_rdns,))?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributeSyntax {
    DirectoryString,
    PrintableString,
    Ia5String,
}

pub(crate) fn tsa_attribute_syntax(
    oid: &asn1::ObjectIdentifier,
) -> Option<(usize, usize, AttributeSyntax)> {
    use AttributeSyntax::*;
    // RFC 5280 Appendix A.1. Unknown OIDs retain the generic name decoder's
    // behavior because their syntax is defined by their own specifications.
    Some(match oid.to_string().as_str() {
        "2.5.4.6" => (2, 2, PrintableString),           // countryName
        "2.5.4.5" => (1, 64, PrintableString),          // serialNumber
        "2.5.4.46" => (1, usize::MAX, PrintableString), // dnQualifier
        "0.9.2342.19200300.100.1.25" => (1, 63, Ia5String), // domainComponent
        "1.2.840.113549.1.9.1" => (1, 255, Ia5String),  // emailAddress
        // commonName, organizationName, organizationalUnitName, title
        "2.5.4.3" | "2.5.4.10" | "2.5.4.11" | "2.5.4.12" => (1, 64, DirectoryString),
        // localityName, stateOrProvinceName, pseudonym
        "2.5.4.7" | "2.5.4.8" | "2.5.4.65" => (1, 128, DirectoryString),
        // surname, name, givenName, initials, generationQualifier
        "2.5.4.4" | "2.5.4.41" | "2.5.4.42" | "2.5.4.43" | "2.5.4.44" => {
            (1, 32768, DirectoryString)
        }
        "2.5.4.13" => (1, usize::MAX, DirectoryString), // description (RFC 4519)
        _ => return None,
    })
}

fn valid_tsa_attribute(attribute: &AttributeTypeValue<'_>) -> bool {
    let Some((min, max, syntax)) = tsa_attribute_syntax(&attribute.type_id) else {
        return true;
    };

    let required_tag = match syntax {
        AttributeSyntax::DirectoryString => None,
        AttributeSyntax::PrintableString => Some(asn1::PrintableString::TAG),
        AttributeSyntax::Ia5String => Some(asn1::IA5String::TAG),
    };
    if required_tag.is_some_and(|tag| tag != attribute.value.tag()) {
        return false;
    }

    let len = match &attribute.value {
        AttributeValue::PrintableString(value) => value.as_str().len(),
        AttributeValue::UniversalString(value) => value.as_utf32_be_bytes().len() / 4,
        AttributeValue::BmpString(value) => {
            let bytes = value.as_utf16_be_bytes();
            if bytes
                .chunks_exact(2)
                .any(|unit| (0xd8..=0xdf).contains(&unit[0]))
            {
                return false;
            }
            bytes.len() / 2
        }
        AttributeValue::AnyString(value) => match value.tag().as_u8() {
            Some(0x0c | 0x14) => match std::str::from_utf8(value.data()) {
                Ok(value) => value.chars().count(),
                Err(_) => return false,
            },
            Some(0x16) if syntax == AttributeSyntax::Ia5String && value.data().is_ascii() => {
                let bytes = value.data();
                if attribute.type_id == asn1::oid!(0, 9, 2342, 19200300, 100, 1, 25)
                    && !(bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                        && bytes
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || *b == b'-'))
                {
                    return false;
                }
                bytes.len()
            }
            _ => return false,
        },
    };
    (min..=max).contains(&len)
}

pub(crate) fn parse_tsa_name(
    py: pyo3::Python<'_>,
    name: Option<&GeneralName<'_>>,
) -> pyo3::PyResult<pyo3::Py<pyo3::PyAny>> {
    let py_gn = match name {
        None => return Ok(py.None()),
        Some(GeneralName::OtherName(data)) => {
            let oid = crate::util::oid_to_py_oid(py, &data.type_id)?;
            crate::util::OTHER_NAME
                .get(py)?
                .call1((oid, data.value.full_data()))?
                .into()
        }
        Some(GeneralName::DirectoryName(data)) => {
            let name = data.unwrap_read();
            if name.is_empty() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "Empty TSTInfo.tsa directoryName",
                ));
            }
            for rdn in name.clone() {
                if rdn.clone().next().is_none() {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "Empty relative distinguished name in TSTInfo.tsa directoryName",
                    ));
                }
                for attribute in rdn {
                    if !valid_tsa_attribute(&attribute) {
                        return Err(pyo3::exceptions::PyValueError::new_err(format!(
                            "Invalid TSTInfo.tsa directoryName attribute {}",
                            attribute.type_id
                        )));
                    }
                }
            }
            let py_name = parse_name(py, name)?;
            crate::util::DIRECTORY_NAME
                .get(py)?
                .call1((py_name,))?
                .into()
        }
        Some(_) => {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "Unsupported GeneralName form in TSTInfo.tsa",
            ));
        }
    };
    Ok(py_gn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptography_x509::common::RawTlv;

    #[test]
    fn tsa_attribute_syntax() {
        let common_name = asn1::oid!(2, 5, 4, 3);
        let country_name = asn1::oid!(2, 5, 4, 6);
        let domain_component = asn1::oid!(0, 9, 2342, 19200300, 100, 1, 25);
        for (type_id, value, valid) in [
            (
                common_name.clone(),
                AttributeValue::AnyString(RawTlv::new(asn1::Utf8String::TAG, b"Test TSA")),
                true,
            ),
            (
                common_name,
                AttributeValue::AnyString(RawTlv::new(asn1::IA5String::TAG, b"Test TSA")),
                false,
            ),
            (
                country_name.clone(),
                AttributeValue::PrintableString(asn1::PrintableString::new("US").unwrap()),
                true,
            ),
            (
                country_name.clone(),
                AttributeValue::PrintableString(asn1::PrintableString::new("USA").unwrap()),
                false,
            ),
            (
                country_name,
                AttributeValue::AnyString(RawTlv::new(asn1::Utf8String::TAG, b"US")),
                false,
            ),
            (
                domain_component.clone(),
                AttributeValue::AnyString(RawTlv::new(asn1::IA5String::TAG, b"example")),
                true,
            ),
            (
                domain_component,
                AttributeValue::AnyString(RawTlv::new(asn1::IA5String::TAG, b"example.test")),
                false,
            ),
        ] {
            assert_eq!(
                valid_tsa_attribute(&AttributeTypeValue { type_id, value }),
                valid
            );
        }
    }

    #[cfg(not(PyPy))]
    #[test]
    fn absent_and_unsupported_tsa_name() {
        use cryptography_x509::name::UnvalidatedIA5String;

        pyo3::Python::initialize();
        pyo3::Python::attach(|py| {
            assert!(parse_tsa_name(py, None).unwrap().is_none(py));

            let dns_name = GeneralName::DNSName(UnvalidatedIA5String("tsa.example"));
            assert!(parse_tsa_name(py, Some(&dns_name))
                .unwrap_err()
                .to_string()
                .contains("Unsupported GeneralName form"));
        });
    }
}
