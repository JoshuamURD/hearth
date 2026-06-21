use serde::{Deserialize, Serialize};

pub type EventId = String;
pub type NodeId = String;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Payload {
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

#[derive(Serialize)]
pub struct EventBody<'a> {
    pub public_key: &'a [u8; 32],
    pub parents: &'a [String],
    pub payload: &'a Payload,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
    pub parents: Vec<EventId>,
    pub payload: Payload,
    pub timestamp: u64,
}

impl Event {
    pub fn body(&self) -> EventBody<'_> {
        EventBody {
            public_key: &self.public_key,
            parents: &self.parents,
            payload: &self.payload,
            timestamp: self.timestamp,
        }
    }

    pub fn signable_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.body()).expect("serialize")
    }
}

pub fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_truncates_to_8_chars() {
        let long = "abcdefghijklmnop";
        assert_eq!(short(long), "abcdefgh");
    }

    #[test]
    fn test_body_excludes_signature_and_id() {
        let event = Event {
            id: "should-not-appear".to_string(),
            public_key: [2u8; 32],
            signature: vec![0u8; 64],
            parents: vec![],
            payload: Payload::HelpRequest {
                description: "body test".to_string(),
            },
            timestamp: 42,
        };
        let bytes = postcard::to_allocvec(&event.body()).unwrap();
        let hex_str = hex::encode(&bytes);
        assert!(!hex_str.contains("should-not-appear"));
    }
}
