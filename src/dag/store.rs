use sled;

use crate::{Dag, Event};

pub struct DagStore {
    db: sled::Db,
}

impl DagStore {
    pub fn open(path: &str) -> Result<Self, sled::Error> {
        Ok(Self {
            db: sled::open(path)?,
        })
    }

    pub fn save_event(&self, event: &Event) -> Result<(), String> {
        let bytes = postcard::to_allocvec(event).map_err(|e| e.to_string())?;
        self.db
            .insert(event.id.as_bytes(), bytes)
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_dag(&self) -> Result<Dag, String> {
        let mut dag = Dag::new();
        for item in self.db.iter() {
            let (_, bytes) = item.map_err(|e| e.to_string())?;
            let event: Event = postcard::from_bytes(&bytes).map_err(|e| e.to_string())?;
            let _ = dag.add_event(event);
        }
        Ok(dag)
    }

    pub fn save_dag(&self, dag: &Dag) -> Result<(), String> {
        for event in dag.events.values() {
            self.save_event(event)?;
        }
        self.db.flush().map_err(|e| e.to_string())?;
        Ok(())
    }
}
