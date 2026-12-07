use super::*;

pub(super) struct Dir(pub(super) PathBuf);
impl Dir {
    pub(super) fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("coordinator-tests-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    pub(super) fn node(&self, g: &GenesisConfig) -> V2Node {
        NOW.set(120);
        V2Node::create(
            &self.0,
            &V2GenesisDoc::from(g),
            key(2),
            Arc::clone(&KEYS),
            clock,
        )
        .unwrap()
    }

    pub(super) fn reopen(&self, id: &DeploymentId) -> Result<V2Node> {
        V2Node::open(
            &self.0,
            id,
            key(2),
            OpenPolicy::Normal,
            Arc::clone(&KEYS),
            clock,
        )
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
