//! A small collection of utilities used to generated [`NsmCertChain`], which is used by [nsm-nitro-enclave-utils](https://crates.io/crates/nsm-nitro-enclave-utils) to self-sign attestation documents in local development environments.

pub mod encode;

use p384::{
    ecdsa::{DerSignature, SigningKey, VerifyingKey},
    elliptic_curve::Generate,
    SecretKey,
};
use std::{str::FromStr, time::Duration};
use x509_cert::{
    builder::{
        profile::{
            cabf::{
                tls::{CertificateType, Subordinate, Subscriber},
                Root,
            },
            BuilderProfile,
        },
        Builder, CertificateBuilder,
    },
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfo,
    time::Validity,
};

/// Subject of the root certificate. The CA/Browser Forum root profile requires a country,
/// organization and common name.
const ROOT_SUBJECT: &str = "CN=nsm-nitro-enclave-utils root,O=nsm-nitro-enclave-utils,C=US";
/// Subject of the intermediate certificate.
const INT_SUBJECT: &str = "CN=nsm-nitro-enclave-utils intermediate,O=nsm-nitro-enclave-utils,C=US";
/// Subject of the end certificate. Domain-validated subscribers keep only the country and
/// common name.
const END_SUBJECT: &str = "CN=nsm-nitro-enclave-utils end,C=US";

pub use x509_cert::{
    der::{Decode as DerDecodeExt, Encode as DerEncodeExt, EncodePem as PemEncodeExt},
    Certificate,
};

/// A bundle that comprises every certificate (and an end signing key) that is used by [nsm-nitro-enclave-utils](https://crates.io/crates/nsm-nitro-enclave-utils) to self-sign attestation documents in local development environments.
#[derive(Clone)]
pub struct NsmCertChain {
    pub root: Certificate,
    pub int: Certificate,
    pub end_signer: EndCertificateSigner,
}

/// Contains the end certificate and its associated signing key
#[derive(Clone)]
pub struct EndCertificateSigner {
    pub cert: Certificate,
    pub signing_key: SigningKey,
}

impl NsmCertChain {
    /// Generates an [`NsmCertChain`] that is valid until the specified [`Duration`].
    ///
    /// These functions are not designed to be called inside a server and can theoretically panic, though that isn't expected behavior.
    pub fn generate(valid_until: Duration) -> Self {
        let root_subject = Name::from_str(ROOT_SUBJECT).expect("root subject");
        let int_subject = Name::from_str(INT_SUBJECT).expect("intermediate subject");
        let end_subject = Name::from_str(END_SUBJECT).expect("end subject");

        let (root_signing_key, root_public_key) = generate_key();
        let root_cert = build_cert(
            Root::new(false, root_subject.clone()).expect("root profile"),
            &root_signing_key,
            root_public_key,
            valid_until,
        );

        let (int_key, int_public_key) = generate_key();
        let int_cert = build_cert(
            Subordinate {
                issuer: root_subject,
                subject: int_subject.clone(),
                path_len_constraint: None,
                emits_ocsp_response: false,
                client_auth: false,
            },
            &root_signing_key,
            int_public_key,
            valid_until,
        );

        let (end_signing_key, end_public_key) = generate_key();
        let end_cert = build_cert(
            Subscriber {
                certificate_type: CertificateType::domain_validated(end_subject, Vec::new())
                    .expect("end certificate type"),
                issuer: int_subject,
                client_auth: false,
            },
            &int_key,
            end_public_key,
            valid_until,
        );

        Self {
            root: root_cert,
            int: int_cert,
            end_signer: EndCertificateSigner {
                cert: end_cert,
                signing_key: end_signing_key,
            },
        }
    }
}

fn build_cert<P>(
    profile: P,
    signing_key: &SigningKey,
    public_key: VerifyingKey,
    valid_until: Duration,
) -> Certificate
where
    P: BuilderProfile,
{
    CertificateBuilder::new(
        profile,
        SerialNumber::new(&[1]).expect("SerialNumber"),
        Validity::from_now(valid_until).expect("Validity"),
        SubjectPublicKeyInfo::from_key(&public_key).expect("SubjectPublicKeyInfo"),
    )
    .expect("CertificateBuilder")
    .build::<_, DerSignature>(signing_key)
    .expect("Certificate")
}

fn generate_key() -> (SigningKey, VerifyingKey) {
    let signing_key = SigningKey::from(SecretKey::generate());
    let verifying_key = *signing_key.verifying_key();
    (signing_key, verifying_key)
}

#[cfg(test)]
mod test {
    use crate::NsmCertChain;
    use std::time::Duration;

    #[test]
    fn generate_chain() {
        let until = Duration::from_secs(0);
        NsmCertChain::generate(until);
    }
}
