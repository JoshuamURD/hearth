use std::collections::HashSet;

use crate::events::{Event, EventId};

use super::Dag;

pub fn export_events(dag: &Dag, ids: &[EventId]) -> Result<Vec<u8>, String> {
    let mut events = Vec::new();
    for id in ids {
        if let Some(ev) = dag.events.get(id) {
            events.push(ev.clone());
        }
    }
    postcard::to_allocvec(&events).map_err(|e| format!("serialize: {}", e))
}

pub fn prepare_sync_for_peer(dag: &Dag, peer_has: &[EventId]) -> Result<Vec<u8>, String> {
    let peer_set: HashSet<EventId> = peer_has.iter().cloned().collect();
    let missing: Vec<EventId> = dag
        .events
        .keys()
        .filter(|id| !peer_set.contains(*id))
        .cloned()
        .collect();
    println!(" [sync] peer is missing {} event(s)", missing.len());
    export_events(dag, &missing)
}

pub fn apply_sync_payload(dag: &mut Dag, payload: &[u8]) -> Result<usize, String> {
    let mut events: Vec<Event> =
        postcard::from_bytes(payload).map_err(|e| format!("deserialize: {}", e))?;
    let mut count = 0;
    loop {
        let before = events.len();
        events.retain(|event| dag.add_event(event.clone()).is_err());
        if events.len() == before {
            break;
        }
        count += before - events.len();
    }
    Ok(count)
}
