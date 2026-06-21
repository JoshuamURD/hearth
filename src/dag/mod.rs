pub mod store;
pub mod sync;

use std::collections::{HashMap, HashSet};

use ed25519_dalek::Signer;

use crate::crypto::calculate_event_id;
use crate::events::{Event, EventId, Payload, short};

#[derive(Debug, Default)]
pub struct Dag {
    pub events: HashMap<EventId, Event>,
    pub children: HashMap<EventId, HashSet<EventId>>,
}

impl Dag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_event(&mut self, event: Event) -> Result<(), String> {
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

    pub fn create_event(
        &mut self,
        signing_key: &ed25519_dalek::SigningKey,
        payload: Payload,
        timestamp: u64,
    ) -> Result<EventId, String> {
        let parents = self.tips();
        let mut event = Event {
            id: String::new(),
            public_key: signing_key.verifying_key().to_bytes(),
            signature: vec![0u8; 64],
            parents,
            payload,
            timestamp,
        };
        event.id = calculate_event_id(&event);
        event.signature = signing_key
            .sign(&event.signable_bytes())
            .to_bytes()
            .to_vec();
        let id = event.id.clone();
        self.add_event(event)?;
        Ok(id)
    }

    pub fn tips(&self) -> Vec<EventId> {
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

    pub fn merge(&mut self, other: &Dag) {
        let mut pending: Vec<Event> = other.events.values().cloned().collect();
        loop {
            let before = pending.len();
            pending.retain(|event| self.add_event(event.clone()).is_err());
            if pending.len() == before {
                break;
            }
        }
    }

    pub fn all_event_ids(&self) -> Vec<EventId> {
        self.events.keys().cloned().collect()
    }

    pub fn prepare_sync_for_peer(&self, peer_has: &[EventId]) -> Result<Vec<u8>, String> {
        sync::prepare_sync_for_peer(self, peer_has)
    }

    pub fn apply_sync_payload(&mut self, payload: &[u8]) -> Result<usize, String> {
        sync::apply_sync_payload(self, payload)
    }

    pub fn print(&self) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signing_key_from_name;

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
            signature: vec![0u8; 64],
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
