use hearth::{Dag, DagStore, Payload, short, signing_key_from_name};

fn main() -> Result<(), String> {
    let alice_key = signing_key_from_name("alice");
    let bob_key = signing_key_from_name("bob");

    // --- Alice's node ---
    let store_a = DagStore::open("alice_db").map_err(|e| e.to_string())?;
    let mut alice = store_a.load_dag().unwrap_or_else(|_| Dag::new());

    if alice.events.is_empty() {
        let req = alice.create_event(
            &alice_key,
            Payload::HelpRequest {
                description: "Need a generator during outage".to_string(),
            },
            1,
        )?;
        alice.create_event(
            &bob_key,
            Payload::OfferHelp {
                request_id: req,
                message: "I have one available".to_string(),
            },
            2,
        )?;
        store_a
            .save_dag(&alice)
            .map_err(|e| e.to_string())?;
        println!("Alice created and saved a new DAG\n");
    } else {
        println!("Alice loaded {} event(s) from disk\n", alice.events.len());
    }

    // --- Bob's node ---
    let store_b = DagStore::open("bob_db").map_err(|e| e.to_string())?;
    let mut bob = store_b.load_dag().unwrap_or_else(|_| Dag::new());

    if bob.events.is_empty() {
        bob.create_event(
            &bob_key,
            Payload::HelpRequest {
                description: "Need water".to_string(),
            },
            3,
        )?;
        store_b
            .save_dag(&bob)
            .map_err(|e| e.to_string())?;
        println!("Bob created and saved a new DAG\n");
    } else {
        println!("Bob loaded {} event(s) from disk\n", bob.events.len());
    }

    // --- Simulate P2P sync over LoRa/mesh ---
    println!("--- P2P Sync ---");
    let alice_ids = alice.all_event_ids();
    println!(
        "Alice has: {:?}",
        alice_ids.iter().map(|id| short(id)).collect::<Vec<_>>()
    );

    let bob_ids = bob.all_event_ids();
    println!(
        "Bob has:   {:?}",
        bob_ids.iter().map(|id| short(id)).collect::<Vec<_>>()
    );

    // Alice sends her ID list to Bob; Bob responds with only the missing events
    let sync_payload = bob
        .prepare_sync_for_peer(&alice_ids)
        .map_err(|e| e.to_string())?;
    println!("Sync payload: {} bytes", sync_payload.len());

    let imported = alice
        .apply_sync_payload(&sync_payload)
        .map_err(|e| e.to_string())?;
    println!("Alice imported {} new event(s)", imported);

    // Persist Alice's updated DAG so the merge survives reboots
    store_a
        .save_dag(&alice)
        .map_err(|e| e.to_string())?;

    println!("\n--- Alice's DAG after sync ---");
    alice.print();

    Ok(())
}
