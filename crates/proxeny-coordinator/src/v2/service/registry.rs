use super::*;
use std::collections::BTreeMap;

type SignerResolver = dyn Fn(&DeploymentId) -> Result<SigningKey> + Send + Sync;

// The map lock only publishes slots. Each tenant serializes its own replay and creation.
#[derive(Default)]
enum OpenState {
    #[default]
    Closed,
    Ready(Arc<V2Node>),
    Failed {
        at: std::time::Instant,
        status: u16,
    },
}
type TenantSlot = Arc<Mutex<OpenState>>;

pub struct MultiTenantV2Registry {
    dir: PathBuf,
    keys: Arc<PreparedV2VerifyingKeys>,
    clock: Clock,
    signer: Box<SignerResolver>,
    nodes: Mutex<BTreeMap<String, TenantSlot>>,
}

impl MultiTenantV2Registry {
    pub fn new(
        dir: PathBuf,
        keys: PreparedV2VerifyingKeys,
        clock: Clock,
        signer: impl Fn(&DeploymentId) -> Result<SigningKey> + Send + Sync + 'static,
    ) -> Self {
        Self {
            dir,
            keys: Arc::new(keys),
            clock,
            signer: Box::new(signer),
            nodes: Mutex::default(),
        }
    }

    fn slot(&self, id: &DeploymentId) -> TenantSlot {
        let mut nodes = self
            .nodes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(nodes.entry(id.as_str().into()).or_default())
    }

    pub fn get(&self, id: &DeploymentId) -> Result<Arc<V2Node>> {
        let known = self
            .nodes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id.as_str())
            .cloned();
        let slot = match known {
            Some(slot) => slot,
            None => {
                // Arbitrary unknown deployment selectors must not allocate permanent slots.
                if !storage::db_path(&self.dir, id)?.try_exists()? {
                    return Err(Rejection::new(404, "Unknown deployment").into());
                }
                self.slot(id)
            }
        };
        let mut state = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*state {
            OpenState::Ready(node) => return Ok(Arc::clone(node)),
            OpenState::Failed { at, status }
                if at.elapsed() < std::time::Duration::from_secs(30) =>
            {
                return Err(Rejection::new(*status, "Tenant open temporarily unavailable").into());
            }
            _ => {}
        }
        let result = (self.signer)(id)
            .and_then(|signer| {
                V2Node::open(
                    &self.dir,
                    id,
                    signer,
                    OpenPolicy::Normal,
                    Arc::clone(&self.keys),
                    self.clock,
                )
            })
            .map(Arc::new);
        *state = match &result {
            Ok(node) => OpenState::Ready(Arc::clone(node)),
            Err(err) => OpenState::Failed {
                at: std::time::Instant::now(),
                status: err.status(),
            },
        };
        result
    }

    pub fn create(&self, doc: &V2GenesisDoc, signer: SigningKey) -> Result<Arc<V2Node>> {
        let id = doc.config()?.deployment_id;
        let slot = self.slot(&id);
        let mut state = slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*state, OpenState::Ready(_)) {
            return Err(Rejection::new(409, "Deployment already exists").into());
        }
        let node = Arc::new(V2Node::create(
            &self.dir,
            doc,
            signer,
            Arc::clone(&self.keys),
            self.clock,
        )?);
        *state = OpenState::Ready(Arc::clone(&node));
        Ok(node)
    }
}
