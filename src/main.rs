use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const KEY_PATH: &str = "node.key";

fn generate_and_save_key() -> Result<SigningKey, Box<dyn std::error::Error>> {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);

    fs::write(KEY_PATH, signing_key.to_bytes())?;

    #[cfg(unix)]
    {
        let mut perms = fs::metadata(KEY_PATH)?.permissions();
        perms.set_mode(0o600); // owner read write only
        fs::set_permissions(KEY_PATH, perms)?;
    }

    println!("Generated new node identity and saved to {}", KEY_PATH);
    Ok(signing_key)
}

fn load_or_create_key() -> Result<SigningKey, Box<dyn std::error::Error>> {
    if Path::new(KEY_PATH).exists() {
        let bytes = fs::read(KEY_PATH)?;
        let array: [u8; 32] = bytes.try_into().map_err(|_| "invalid key file length")?;
        Ok(SigningKey::from(array))
    } else {
        generate_and_save_key()
    }
}

type EventId = String;
type NodeId = String;

#[derive(Debug, Clone)]
struct Event {
    id: EventId,
    public_key: [u8; 32],
    signature: [u8; 64],
    parents: Vec<EventId>,
    payload: Payload,
    timestamp: u64,
}

impl Event {
    fn signable_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Body<'a> {
            public_key: &'a [u8; 32],
            parents: &'a [String],
            payload: &'a Payload,
            timestamp: u64,
        }

        let body = Body {
            public_key: &self.public_key,
            parents: &self.parents,
            payload: &self.payload,
            timestamp: self.timestamp,
        };

        postcard::to_allocvec(&body).expect("serialize")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Payload {
    HelpRequest {
        description: String,
    },
    OfferHelp {
        request_id: EventId,
        message: String,
    },
    Attestation {
        subject_id: EventId,
        statement: String,
    },
}

#[derive(Debug, Default)]
struct Dag {
    events: HashMap<EventId, Event>,
    children: HashMap<EventId, HashSet<EventId>>,
}

impl Dag {
    fn new() -> Self {
        Self::default()
    }

    fn add_event(&mut self, event: Event) -> Result<(), String> {
        if self.events.contains_key(&event.id) {
            return Ok(());
        }

        for parent in &event.parents {
            if !self.events.contains_key(parent) {
                return Err(format!("missing parent event: {}", parent));
            }
        }

        let expected_id = calculate_event_id(&event);

        if expected_id != event.id {
            return Err("event hash does not match event constraints".to_string());
        }

        for parent in &event.parents {
            self.children
                .entry(parent.clone())
                .or_default()
                .insert(event.id.clone());
        }

        self.events.insert(event.id.clone(), event);
        Ok(())
    }

    fn create_event(
        &mut self,
        signing_key: &ed25519_dalek::SigningKey,
        payload: Payload,
        timestamp: u64,
    ) -> Result<EventId, String> {
        let parents = self.tips();
        let mut event = Event {
            id: String::new(),
            public_key: signing_key.verifying_key().to_bytes(),
            signature: [0u8; 64],
            parents,
            payload,
            timestamp,
        };
        event.id = calculate_event_id(&event);
        event.signature = signing_key.sign(&event.signable_bytes()).to_bytes();
        let id = event.id.clone();
        self.add_event(event)?;
        Ok(id)
    }

    fn tips(&self) -> Vec<EventId> {
        self.events
            .keys()
            .filter(|id| {
                self.children
                    .get(*id)
                    .map(|children| children.is_empty())
                    .unwrap_or(true)
            })
            .cloned()
            .collect()
    }

    fn merge(&mut self, other: &Dag) {
        let mut pending: Vec<Event> = other.events.values().cloned().collect();
        // Retry loop in case events arrive out of order
        loop {
            let before = pending.len();
            pending.retain(|event| self.add_event(event.clone()).is_err());
            if pending.len() == before {
                break;
            }
        }
    }

    fn print(&self) {
        for event in self.events.values() {
            let short_key = hex::encode(&event.public_key[..4]);
            println!("{} by {}", short(&event.id), short_key);
            println!(
                " parents: {:?}",
                event.parents.iter().map(|p| short(p)).collect::<Vec<_>>()
            );
            println!(" payload: {:?}\n", event.payload);
        }
        println!(
            "Current tips: {:?}",
            self.tips().iter().map(|p| short(p)).collect::<Vec<_>>()
        );
    }
}

fn calculate_event_id(event: &Event) -> EventId {
    let mut copy = event.clone();
    copy.id = String::new();
    let bytes = postcard::to_allocvec(&copy).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn signing_key_from_name(name: &str) -> ed25519_dalek::SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    let seed: [u8; 32] = hasher.finalize().into();
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

fn main() -> Result<(), String> {
    let mut alice = Dag::new();
    let alice_key = signing_key_from_name("alice");
    let bob_key = signing_key_from_name("bob");
    let carol_key = signing_key_from_name("carol");

    let request_id = alice.create_event(
        &alice_key,
        Payload::HelpRequest {
            description: "Need a generator during outage".to_string(),
        },
        1,
    )?;

    alice.create_event(
        &bob_key,
        Payload::OfferHelp {
            request_id: request_id.clone(),
            message: "I have one available".to_string(),
        },
        2,
    )?;

    alice.create_event(
        &carol_key,
        Payload::Attestation {
            subject_id: request_id,
            statement: "Alice in the affected area".to_string(),
        },
        3,
    )?;

    alice.print();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_single_event() {
        let mut dag = Dag::new();
        let key = signing_key_from_name("alice");
        let id = dag
            .create_event(
                &key,
                Payload::HelpRequest {
                    description: "Test".to_string(),
                },
                1,
            )
            .unwrap();

        assert!(dag.events.contains_key(&id));
        assert_eq!(dag.tips(), vec![id]);
    }

    #[test]
    fn test_event_has_content_hash() {
        let mut dag = Dag::new();
        let key = signing_key_from_name("alice");
        let id = dag
            .create_event(
                &key,
                Payload::HelpRequest {
                    description: "Test".to_string(),
                },
                1,
            )
            .unwrap();

        let event = dag.events.get(&id).unwrap();
        let expected_hash = calculate_event_id(event);
        assert_eq!(event.id, expected_hash, "Event ID must be hash of contents");
    }

    #[test]
    fn test_tampered_events_rejection() {
        let mut dag = Dag::new();
        let orphan = Event {
            id: "fake".to_string(),
            public_key: [0u8; 32],
            signature: [0u8; 64],
            parents: vec!["non_existent_parent".to_string()],
            payload: Payload::HelpRequest {
                description: "Noparents exist".to_string(),
            },
            timestamp: 1,
        };

        let result = dag.add_event(orphan);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("missing parent event"));
    }

    #[test]
    fn test_merge_two_dags() {
        let mut alice = Dag::new();
        let alice_key = signing_key_from_name("alice");
        let bob_key = signing_key_from_name("bob");
        let request_id = alice
            .create_event(
                &alice_key,
                Payload::HelpRequest {
                    description: "Need help".to_string(),
                },
                1,
            )
            .unwrap();

        let mut bob = Dag::new();
        bob.create_event(
            &bob_key,
            Payload::OfferHelp {
                request_id: request_id.clone(),
                message: "I can help".to_string(),
            },
            2,
        )
        .unwrap();

        alice.merge(&bob);

        assert!(alice.events.contains_key(&request_id));
        assert_eq!(alice.events.len(), 2);
    }
}
