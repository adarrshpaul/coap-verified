//! A private key that is loaded when somebody needs it.

use std::sync::OnceLock;

use zeroize::Zeroizing;

use super::{Buf, KeyProvider, SigningKey};
use crate::{Config, CryptoError, CryptoOperation, HashAlgorithm, SignatureAlgorithm};

/// Loading a key computes the public one, which is 9 of 10 parts of the work for the first hello. With
/// this, a stranger without a cookie does not cause it.
#[derive(Debug)]
pub(crate) struct LateKey {
    provider: &'static dyn KeyProvider,
    der: Der,
    key: OnceLock<Box<dyn SigningKey>>,
}

struct Der(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for Der {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

impl LateKey {
    pub(crate) fn boxed(config: &Config, der: &[u8]) -> Box<dyn SigningKey> {
        Box::new(Self {
            provider: config.crypto_provider().key_provider,
            der: Der(Zeroizing::new(der.to_vec())),
            key: OnceLock::new(),
        })
    }

    fn get(&self) -> &dyn SigningKey {
        // A malformed key is an error of the program that made the `DtlsCertificate`.
        let load = || self.provider.load_private_key(&self.der.0);
        &**self
            .key
            .get_or_init(|| load().expect("Failed to load private key"))
    }
}

impl SigningKey for LateKey {
    fn sign(&mut self, data: &[u8], hash: HashAlgorithm, out: &mut Buf) -> Result<(), CryptoError> {
        self.get();
        let failed = CryptoError::OperationFailed(CryptoOperation::Sign);
        self.key.get_mut().ok_or(failed)?.sign(data, hash, out)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.get().algorithm()
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        self.get().hash_algorithm()
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        self.get().supported_hash_algorithms()
    }
}
