//! On Linux and Windows the guard can reach every folder itself, so nobody has to help it.

use crate::lock;
use crate::service::{Service, TURNED_OFF};
use haltward_ipc::{Guard, GuardState};

impl Service {
    pub fn files_status(&self, _: u32) -> Guard {
        let shared = lock(&self.files).clone();
        if lock(&self.settings).files {
            return shared;
        }
        Guard { name: shared.name, state: GuardState::Off, detail: TURNED_OFF.into() }
    }
}
