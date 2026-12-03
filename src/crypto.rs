//! age encryption, including plugin identities such as Secure Enclave and YubiKey.

use age::{Decryptor, Encryptor, Identity, Recipient};
use anyhow::{Result, anyhow};
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// Encrypt to every recipient. One recipient failing to wrap is fatal, a store
/// that silently drops its recovery key is worse than no store.
pub(crate) fn encrypt(
    plaintext: &[u8],
    recipients: &[Box<dyn Recipient + Send>],
) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Err(anyhow!(
            "no recipients, refusing to write an unreadable file"
        ));
    }
    let refs: Vec<&dyn Recipient> = recipients
        .iter()
        .map(|r| -> &dyn Recipient { r.as_ref() })
        .collect();
    let encryptor = Encryptor::with_recipients(refs.into_iter())
        .map_err(|e| anyhow!("could not build encryptor: {e}"))?;

    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out)?;
    writer.write_all(plaintext)?;
    writer.finish()?;
    Ok(out)
}

/// One record per line, hex rather than armour because age armour spans several lines
pub(crate) fn encrypt_line(plaintext: &[u8], recipient: &StoreRecipient) -> Result<String> {
    Ok(hex::encode(encrypt(plaintext, &[recipient.boxed()])?))
}

#[cfg(feature = "host")]
pub(crate) fn decrypt_line(line: &str, key: &StoreKey) -> Result<Zeroizing<Vec<u8>>> {
    let raw = hex::decode(line.trim()).map_err(|e| anyhow!("bad audit line: {e}"))?;
    decrypt(&raw, &[key.identity()])
}

/// Plaintext is never larger than its ciphertext, so the buffer is sized once and never grown,
/// which would free a copy of the plaintext without wiping it. It wipes itself when dropped
pub(crate) fn decrypt(
    ciphertext: &[u8],
    identities: &[Box<dyn Identity>],
) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor = Decryptor::new_buffered(ciphertext)?;
    let refs: Vec<&dyn Identity> = identities.iter().map(AsRef::as_ref).collect();
    let mut reader = decryptor.decrypt(refs.into_iter())?;
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    reader.read_to_end(&mut out)?;
    Ok(out)
}

pub(crate) use key::{StoreKey, StoreRecipient};

mod key {
    #![expect(
        deprecated,
        reason = "a classic store is still made, opened and written"
    )]

    use super::{Identity, Recipient};
    use age::secrecy::SecretString;
    use age::{pq, x25519};
    use std::fmt;
    use std::str::FromStr;

    /**
     * The key that opens every secret. A classic store has an X25519 key. One made or rekeyed with
     * `--post-quantum` has age's hybrid of ML-KEM-768 and X25519, which holds while either half does.
     * age deprecates classic encryption, and a classic store takes writes until its owner rekeys it,
     * so these two types are the only place that allows it
     **/
    #[derive(Clone)]
    pub(crate) enum StoreKey {
        Classic(x25519::Identity),
        Hybrid(pq::Identity),
    }

    const HYBRID_KEY_PREFIX: &str = "AGE-SECRET-KEY-PQ-";
    const HYBRID_RECIPIENT_PREFIX: &str = "age1pq1";

    impl StoreKey {
        pub(crate) fn generate() -> Self {
            Self::Classic(x25519::Identity::generate())
        }

        pub(crate) fn generate_hybrid() -> Self {
            Self::Hybrid(pq::Identity::generate())
        }

        pub(crate) fn to_public(&self) -> StoreRecipient {
            match self {
                Self::Classic(key) => StoreRecipient::Classic(key.to_public()),
                Self::Hybrid(key) => StoreRecipient::Hybrid(key.to_public()),
            }
        }

        pub(crate) fn to_string(&self) -> SecretString {
            match self {
                Self::Classic(key) => key.to_string(),
                Self::Hybrid(key) => key.to_string(),
            }
        }

        pub(crate) fn identity(&self) -> Box<dyn Identity> {
            match self {
                Self::Classic(key) => Box::new(key.clone()),
                Self::Hybrid(key) => Box::new(key.clone()),
            }
        }
    }

    impl FromStr for StoreKey {
        type Err = &'static str;

        fn from_str(text: &str) -> Result<Self, Self::Err> {
            if text.starts_with(HYBRID_KEY_PREFIX) {
                text.parse().map(Self::Hybrid)
            } else {
                text.parse().map(Self::Classic)
            }
        }
    }

    #[derive(Clone, PartialEq, Eq)]
    pub(crate) enum StoreRecipient {
        Classic(x25519::Recipient),
        Hybrid(pq::Recipient),
    }

    impl StoreRecipient {
        pub(crate) fn is_hybrid(&self) -> bool {
            matches!(self, Self::Hybrid(_))
        }

        pub(crate) fn boxed(&self) -> Box<dyn Recipient + Send> {
            match self {
                Self::Classic(to) => Box::new(to.clone()),
                Self::Hybrid(to) => Box::new(to.clone()),
            }
        }
    }

    impl fmt::Display for StoreRecipient {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Classic(to) => to.fmt(f),
                Self::Hybrid(to) => to.fmt(f),
            }
        }
    }

    impl FromStr for StoreRecipient {
        type Err = &'static str;

        fn from_str(text: &str) -> Result<Self, Self::Err> {
            if text.starts_with(HYBRID_RECIPIENT_PREFIX) {
                text.parse().map(Self::Hybrid)
            } else {
                text.parse().map(Self::Classic)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_x25519() {
        let id = StoreKey::generate();
        let recipients: Vec<Box<dyn Recipient + Send>> = vec![id.to_public().boxed()];
        let identities: Vec<Box<dyn Identity>> = vec![id.identity()];

        let ct = encrypt(b"correct horse battery staple", &recipients).unwrap();
        assert_ne!(ct, b"correct horse battery staple");
        let pt = decrypt(&ct, &identities).unwrap();
        assert_eq!(&pt[..], b"correct horse battery staple");
    }

    #[test]
    fn refuses_empty_recipients() {
        assert!(encrypt(b"x", &[]).is_err());
    }

    #[test]
    fn wrong_identity_fails() {
        let a = StoreKey::generate();
        let b = StoreKey::generate();
        let ct = encrypt(b"secret", &[a.to_public().boxed()]).unwrap();
        assert!(decrypt(&ct, &[b.identity()]).is_err());
    }

    #[test]
    fn round_trip_hybrid() {
        let key = StoreKey::generate_hybrid();
        let ct = encrypt(b"correct horse", &[key.to_public().boxed()]).unwrap();
        assert_eq!(
            &decrypt(&ct, &[key.identity()]).unwrap()[..],
            b"correct horse"
        );
        // The classic key of another store opens nothing a hybrid key wrote
        assert!(decrypt(&ct, &[StoreKey::generate().identity()]).is_err());
    }

    /// A wrap holds the key as text, so the text alone has to say which kind it is
    #[test]
    fn a_key_and_its_recipient_are_read_by_their_prefix() {
        use age::secrecy::ExposeSecret;
        for key in [StoreKey::generate(), StoreKey::generate_hybrid()] {
            let text = key.to_string();
            let back: StoreKey = text.expose_secret().parse().unwrap();
            assert!(back.to_public() == key.to_public());
            let public = key.to_public().to_string();
            assert!(public.parse::<StoreRecipient>().unwrap() == key.to_public());
        }
        assert!(StoreKey::generate_hybrid().to_public().is_hybrid());
        assert!(!StoreKey::generate().to_public().is_hybrid());
    }
}
