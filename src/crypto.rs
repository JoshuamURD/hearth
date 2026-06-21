use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::events::Event;

const KEY_PATH: &str = "node.key";

pub fn generate_and_save_key() -> Result<SigningKey, Box<dyn std::error::Error>> {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);

    fs::write(KEY_PATH, signing_key.to_bytes())?;

    #[cfg(unix)]
    {
        let mut perms = fs::metadata(KEY_PATH)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(KEY_PATH, perms)?;
    }

    println!("Generated new node identity and saved to {}", KEY_PATH);
    Ok(signing_key)
}

pub fn load_or_create_key() -> Result<SigningKey, Box<dyn std::error::Error>> {
    if Path::new(KEY_PATH).exists() {
        let bytes = fs::read(KEY_PATH)?;
        let array: [u8; 32] = bytes.try_into().map_err(|_| "invalid key file length")?;
        Ok(SigningKey::from(array))
    } else {
        generate_and_save_key()
    }
}

pub fn signing_key_from_name(name: &str) -> SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    let seed: [u8; 32] = hasher.finalize().into();
    SigningKey::from_bytes(&seed)
}

pub fn calculate_event_id(event: &Event) -> String {
    let bytes = postcard::to_allocvec(&event.body()).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{Event, Payload};

    #[test]
    fn test_signing_key_from_name_is_deterministic() {
        let key1 = signing_key_from_name("alice");
        let key2 = signing_key_from_name("alice");
        assert_eq!(key1.to_bytes(), key2.to_bytes());
    }

    #[test]
    fn test_signing_key_from_name_differs_per_name() {
        let key1 = signing_key_from_name("alice");
        let key2 = signing_key_from_name("bob");
        assert_ne!(key1.to_bytes(), key2.to_bytes());
    }

    #[test]
    fn test_calculate_event_id_is_deterministic() {
        let event = Event {
            id: String::new(),
            public_key: [1u8; 32],
            signature: vec![0u8; 64],
            parents: vec![],
            payload: Payload::HelpRequest {
                description: "test".to_string(),
            },
            timestamp: 1,
        };
        let h1 = calculate_event_id(&event);
        let h2 = calculate_event_id(&event);
        assert_eq!(h1, h2);
    }
}
