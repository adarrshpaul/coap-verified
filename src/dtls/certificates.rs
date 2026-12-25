//! Certificates for DTLS (RFC 7252 section 9.1.3.3): our own, and the check of the others.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use std::sync::{Mutex, PoisonError};

use dimpl::{CertificateVerifier, DtlsCertificate};
use pki_types::pem::PemObject;
use pki_types::{
    alg_id, AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer, ServerName,
    SignatureVerificationAlgorithm, TrustAnchor, UnixTime,
};
use web_time::{SystemTime, UNIX_EPOCH};
use webpki::{EndEntityCert, KeyUsage};

use super::DtlsError;

fn refused(why: impl ToString) -> DtlsError {
    DtlsError::Certificate(why.to_string())
}

/// Our own certificate and its private key. The key is ECDSA with the curve P-256 or P-384.
#[derive(Clone)]
pub struct Certificate {
    pub(super) own: DtlsCertificate,
    pub(super) chain: Vec<Vec<u8>>,
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("certificates", &(1 + self.chain.len()))
            .finish_non_exhaustive()
    }
}

impl Certificate {
    /// Reads PEM text. `chain` starts with our certificate. The certificates of other
    /// authorities, between ours and the root, come after it.
    ///
    /// # Errors
    /// There is no certificate or no key, or the key has a different type, or does not belong to
    /// the certificate.
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, DtlsError> {
        let chain = certificates(chain)?;
        let key = PrivateKeyDer::from_pem_slice(key).map_err(refused)?;
        Self::from_der(chain, key.secret_der())
    }

    /// The same, for DER bytes. The key is in PKCS#8 or SEC 1 format.
    ///
    /// # Errors
    /// See [`Certificate::from_pem`].
    pub fn from_der(chain: Vec<Vec<u8>>, key: &[u8]) -> Result<Self, DtlsError> {
        let mut chain = chain.into_iter();
        let certificate = chain.next().ok_or_else(|| refused("no certificate"))?;
        check_key(&certificate, key)?;
        Ok(Self {
            own: DtlsCertificate {
                certificate,
                private_key: key.to_vec(),
            },
            chain: chain.collect(),
        })
    }

    /// For a client that has no certificate. The DTLS crate always wants a key.
    pub(super) fn none() -> Result<Self, DtlsError> {
        let config = dimpl::Config::default();
        let scheme = dimpl::crypto::SignatureScheme::ECDSA_SECP256R1_SHA256;
        let provider = config.crypto_provider().key_provider;
        let key = provider.generate_signing_key(scheme).map_err(refused)?;
        Ok(Self {
            own: DtlsCertificate {
                certificate: Vec::new(),
                private_key: key.private_key.clone(),
            },
            chain: Vec::new(),
        })
    }
}

/// A key that does not belong to the certificate would fail in every handshake, without a clear
/// reason. So sign something, and check it with the certificate.
fn check_key(certificate: &[u8], key: &[u8]) -> Result<(), DtlsError> {
    let config = dimpl::Config::default();
    let provider = config.crypto_provider().key_provider;
    let mut key = provider
        .load_private_key(key)
        .map_err(|_| refused("the key is not ECDSA with P-256 or P-384"))?;
    let mut signature = dimpl::crypto::Buf::new();
    let hash = key.hash_algorithm();
    key.sign(b"coap", hash, &mut signature).map_err(refused)?;
    let der = CertificateDer::from(certificate);
    let certificate = EndEntityCert::try_from(&der).map_err(refused)?;
    let belongs = ALGORITHMS.iter().any(|a| {
        certificate
            .verify_signature(*a, b"coap", &signature)
            .is_ok()
    });
    if belongs {
        Ok(())
    } else {
        Err(refused("the key does not belong to the certificate"))
    }
}

fn certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, DtlsError> {
    let mut found = Vec::new();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        found.push(certificate.map_err(refused)?.to_vec());
    }
    if found.is_empty() {
        return Err(refused("no certificate"));
    }
    Ok(found)
}

/// The authorities whose certificates are good. There is no default: a device normally has the
/// one authority of its owner.
#[derive(Clone, Debug)]
pub struct Roots(Arc<Vec<TrustAnchor<'static>>>);

impl Roots {
    /// Reads one or more certificates in PEM text.
    ///
    /// # Errors
    /// There is no certificate, or one is damaged.
    pub fn from_pem(pem: &[u8]) -> Result<Self, DtlsError> {
        Self::from_der(&certificates(pem)?)
    }

    /// The same, for DER bytes.
    ///
    /// # Errors
    /// See [`Roots::from_pem`].
    pub fn from_der(certificates: &[Vec<u8>]) -> Result<Self, DtlsError> {
        let mut anchors = Vec::new();
        for der in certificates {
            let der = CertificateDer::from(&der[..]);
            let anchor = webpki::anchor_from_trusted_cert(&der).map_err(refused)?;
            anchors.push(anchor.to_owned());
        }
        if anchors.is_empty() {
            return Err(refused("no certificate"));
        }
        Ok(Self(Arc::new(anchors)))
    }
}

/// Checks the certificate of the peer, and remembers its name.
pub(super) struct Checker {
    roots: Roots,
    /// The name that the certificate of a server must have. `None` for a check of clients.
    server: Option<ServerName<'static>>,
    found: Mutex<Option<String>>,
}

impl Checker {
    pub(super) fn of_clients(roots: Roots) -> Arc<Self> {
        Arc::new(Self {
            roots,
            server: None,
            found: Mutex::new(None),
        })
    }

    pub(super) fn of_server(roots: Roots, name: &str) -> Result<Arc<Self>, DtlsError> {
        let name = ServerName::try_from(name.to_string()).map_err(refused)?;
        Ok(Arc::new(Self {
            roots,
            server: Some(name),
            found: Mutex::new(None),
        }))
    }

    pub(super) fn take_found(&self) -> Option<String> {
        self.found
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn check(&self, chain: &[&[u8]], now: UnixTime) -> Option<String> {
        let (first, others) = chain.split_first()?;
        let first = CertificateDer::from(*first);
        let others: Vec<_> = others.iter().map(|c| CertificateDer::from(*c)).collect();
        let certificate = EndEntityCert::try_from(&first).ok()?;
        let usage = match self.server {
            Some(_) => KeyUsage::server_auth(),
            None => KeyUsage::client_auth(),
        };
        certificate
            .verify_for_usage(ALGORITHMS, &self.roots.0, &others, now, usage, None, None)
            .ok()?;
        if let Some(name) = &self.server {
            certificate.verify_is_valid_for_subject_name(name).ok()?;
            return Some(String::new());
        }
        // A device without a name could not be told apart from the others.
        let name = certificate
            .valid_dns_names()
            .chain(certificate.valid_uri_names())
            .next()
            .map(ToString::to_string)
            .or_else(|| common_name(certificate.subject()));
        name.filter(|n| !n.is_empty())
    }
}

impl CertificateVerifier for Checker {
    fn verify(&self, chain: &[&[u8]]) -> bool {
        let since = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = UnixTime::since_unix_epoch(since.unwrap_or_default());
        let found = self.check(chain, now);
        let good = found.is_some();
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = found;
        good
    }
}

/// One DER element: its tag, its content and the bytes after it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, rest) = input.split_first()?;
    let (first, mut rest) = rest.split_first()?;
    let mut len = usize::from(*first);
    if len > 0x80 {
        let size = len & 0x7f;
        if size > 2 {
            return None;
        }
        let (bytes, after) = rest.split_at_checked(size)?;
        len = bytes.iter().fold(0, |sum, b| sum << 8 | usize::from(*b));
        rest = after;
    } else if len == 0x80 {
        return None;
    }
    let (content, after) = rest.split_at_checked(len)?;
    Some((*tag, content, after))
}

/// The last "CN" of a subject (RFC 5280 section 4.1.2.6), which is the most specific one.
fn common_name(mut subject: &[u8]) -> Option<String> {
    const COMMON_NAME: &[u8] = &[0x55, 4, 3];
    let mut name = None;
    while let Some((0x31, mut set, rest)) = element(subject) {
        while let Some((0x30, attribute, others)) = element(set) {
            let (_, kind, value) = element(attribute)?;
            // UTF8String or PrintableString
            if let (COMMON_NAME, Some((0x0c | 0x13, text, _))) = (kind, element(value)) {
                name = core::str::from_utf8(text).ok().map(ToString::to_string);
            }
            set = others;
        }
        subject = rest;
    }
    name
}

/// ECDSA in Rust, so that no C compiler is necessary. RSA is not here: RFC 7252 requires
/// ECDSA, and devices of this size do not use RSA.
static ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    &Ecdsa(Curve::P256, Hash::Sha256),
    &Ecdsa(Curve::P256, Hash::Sha384),
    &Ecdsa(Curve::P384, Hash::Sha256),
    &Ecdsa(Curve::P384, Hash::Sha384),
];

#[derive(Debug, Clone, Copy)]
enum Curve {
    P256,
    P384,
}

#[derive(Debug, Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
}

#[derive(Debug)]
struct Ecdsa(Curve, Hash);

impl SignatureVerificationAlgorithm for Ecdsa {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        use sha2::Digest;

        let hash = match self.1 {
            Hash::Sha256 => sha2::Sha256::digest(message).to_vec(),
            Hash::Sha384 => sha2::Sha384::digest(message).to_vec(),
        };
        match self.0 {
            Curve::P256 => {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key);
                let signature = p256::ecdsa::Signature::from_der(signature);
                key.and_then(|k| k.verify_prehash(&hash, &signature?))
            }
            Curve::P384 => {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key);
                let signature = p384::ecdsa::Signature::from_der(signature);
                key.and_then(|k| k.verify_prehash(&hash, &signature?))
            }
        }
        .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self.0 {
            Curve::P256 => alg_id::ECDSA_P256,
            Curve::P384 => alg_id::ECDSA_P384,
        }
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self.1 {
            Hash::Sha256 => alg_id::ECDSA_SHA256,
            Hash::Sha384 => alg_id::ECDSA_SHA384,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_common_name_of_a_subject_is_the_name() {
        // O=x, CN=a, CN=lamp
        let subject = [
            0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 4, 10, 0x0c, 1, b'x', //
            0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 4, 3, 0x0c, 1, b'a', //
            0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 4, 3, 0x13, 4, b'l', b'a', b'm', b'p',
        ];
        assert_eq!(common_name(&subject).as_deref(), Some("lamp"));
        assert_eq!(common_name(&subject[..12]), None);
        // Damaged input ends without a panic.
        for end in 0..subject.len() {
            let _ = common_name(&subject[..end]);
            let mut bad = subject;
            bad[end] = 0xff;
            let _ = common_name(&bad);
        }
    }
}
