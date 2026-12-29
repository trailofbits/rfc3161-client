//! Match the optional TSTInfo.tsa against the verified signer's subject names.

use cryptography_x509::certificate::Certificate;
use cryptography_x509::name::{GeneralName, OtherName};
use cryptography_x509::oid::SUBJECT_ALTERNATIVE_NAME_OID;
use openssl::x509::{X509Name, X509NameRef, X509Ref};
use pyo3::{exceptions::PyValueError, PyResult};

pub(crate) fn verify_name(name: &GeneralName<'_>, signer: &X509Ref) -> PyResult<()> {
    match name {
        GeneralName::DirectoryName(dn) => {
            let der = asn1::write_single(dn)
                .map_err(|e| PyValueError::new_err(format!("Unable to encode TSA name: {e}")))?;
            let tsa = X509Name::from_der(&der)
                .map_err(|e| PyValueError::new_err(format!("Invalid TSA name: {e}")))?;

            // Use X509_NAME_cmp via try_cmp to match OpenSSL's own timestamp
            // verifier. This follows OpenSSL's case and whitespace rules,
            // which do not perform full Unicode normalization.
            let matches = |candidate: &X509NameRef| {
                tsa.try_cmp(candidate)
                    .map(|order| order.is_eq())
                    .map_err(|e| PyValueError::new_err(format!("Unable to compare TSA name: {e}")))
            };
            if matches(signer.subject_name())? {
                return Ok(());
            }
            if let Some(names) = signer.subject_alt_names() {
                for candidate in names.iter().filter_map(|name| name.directory_name()) {
                    if matches(candidate)? {
                        return Ok(());
                    }
                }
            }
        }
        GeneralName::OtherName(other) if matches_other_name(other, signer)? => return Ok(()),
        _ => {}
    }
    Err(PyValueError::new_err(
        "TSTInfo.tsa does not match a subject name of the signer.",
    ))
}

// The OpenSSL bindings don't expose otherName. Compare its type ID and DER value.
fn matches_other_name(other: &OtherName<'_>, signer: &X509Ref) -> PyResult<bool> {
    let der = signer
        .to_der()
        .map_err(|e| PyValueError::new_err(format!("Unable to serialize pkcs7 signer: {e}")))?;
    let cert = asn1::parse_single::<Certificate>(&der)
        .map_err(|e| PyValueError::new_err(format!("Invalid signing certificate: {e}")))?;
    let extensions = cert
        .extensions()
        .map_err(|e| PyValueError::new_err(format!("Duplicate signer extension: {}", e.0)))?;
    let Some(san) = extensions.get_extension(&SUBJECT_ALTERNATIVE_NAME_OID) else {
        return Ok(false);
    };
    let mut names = san
        .value::<asn1::SequenceOf<GeneralName>>()
        .map_err(|e| PyValueError::new_err(format!("Invalid subject alternative name: {e}")))?;
    Ok(names.any(|name| matches!(name, GeneralName::OtherName(value) if &value == other)))
}
