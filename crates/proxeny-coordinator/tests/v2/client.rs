use super::*;
pub const CLIENT: &str = "https://client.example";
pub const TOKEN: (&str, &str) = (
    "x-proxeny-read-token",
    "0404040404040404040404040404040404040404040404040404040404040404",
);

pub struct Dir(pub PathBuf);
impl Dir {
    pub fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("proxeny-v2-http-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    pub fn create(&self, config: &GenesisConfig, clock: Clock) -> Client {
        let node = V2Node::create(
            &self.0,
            &V2GenesisDoc::from(config),
            key(2),
            Arc::clone(&KEYS),
            clock,
        )
        .unwrap();
        Client::new(v2::http::router(Arc::new(node), CLIENT.into()).unwrap())
    }

    pub fn open(&self, id: &DeploymentId, clock: Clock) -> Client {
        self.open_with_signer(id, key(2), clock)
    }

    pub fn open_with_signer(&self, id: &DeploymentId, signer: SigningKey, clock: Clock) -> Client {
        let node = V2Node::open(
            &self.0,
            id,
            signer,
            v2::OpenPolicy::Normal,
            Arc::clone(&KEYS),
            clock,
        )
        .unwrap();
        Client::new(v2::http::router(Arc::new(node), CLIENT.into()).unwrap())
    }

    pub fn db(&self, id: &DeploymentId) -> Connection {
        Connection::open(self.0.join(format!("{}.db", id.as_str()))).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

pub struct Client {
    rt: tokio::runtime::Runtime,
    service: TowerToHyperService<Router>,
}
pub struct Reply {
    pub headers: HeaderMap,
    pub bytes: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap()
    }

    pub fn binary(&self) -> &[u8] {
        assert_eq!(
            self.headers[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        &self.bytes
    }
}

impl Client {
    pub fn new(app: Router) -> Self {
        Self {
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap(),
            service: TowerToHyperService::new(app),
        }
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        raw: Vec<u8>,
        expected: u16,
    ) -> Reply {
        let mut req = Request::builder().method(method).uri(format!("/v2/{path}"));
        for &(name, value) in headers {
            req = req.header(name, value);
        }
        self.rt.block_on(async {
            let response = self
                .service
                .call(req.body(Body::from(raw)).unwrap())
                .await
                .unwrap();
            let (parts, body) = response.into_parts();
            let bytes = to_bytes(body, 4 * 1024 * 1024).await.unwrap().to_vec();
            assert_eq!(
                parts.status.as_u16(),
                expected,
                "{method} {path}: {}",
                String::from_utf8_lossy(&bytes[..bytes.len().min(512)])
            );
            let cache = if expected == 200 && path.starts_with("tile/") && !path.contains(".p/") {
                "public, max-age=31536000, immutable"
            } else {
                "no-store"
            };
            assert_eq!(parts.headers[header::CACHE_CONTROL], cache);
            assert_eq!(parts.headers["x-content-type-options"], "nosniff");
            assert_eq!(parts.headers["referrer-policy"], "no-referrer");
            let reply = Reply {
                headers: parts.headers,
                bytes,
            };
            if expected >= 400 {
                assert!(reply.json()["error"].is_string());
            }
            reply
        })
    }

    pub fn post(&self, path: &str, v: &Value, h: &[(&str, &str)], status: u16) -> Value {
        let mut headers = h.to_vec();
        headers.push(("content-type", "application/json"));
        self.request(
            "POST",
            path,
            &headers,
            canonical_json_bytes(v).unwrap(),
            status,
        )
        .json()
    }

    pub fn get(&self, path: &str, h: &[(&str, &str)], status: u16) -> Reply {
        self.request("GET", path, h, vec![], status)
    }

    pub fn note(&self) -> tlog::SignedNote {
        let r = self.get("checkpoint", &[], 200);
        assert_eq!(r.headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        tlog::parse_signed_note(std::str::from_utf8(&r.bytes).unwrap()).unwrap()
    }

    pub fn head(&self) -> tlog::CheckpointBody {
        self.control_head().0
    }

    fn control_head(&self) -> (tlog::CheckpointBody, String) {
        let r = self.get("checkpoint/head", &[], 200);
        let note = tlog::parse_signed_note(std::str::from_utf8(&r.bytes).unwrap()).unwrap();
        (
            tlog::CheckpointBody::parse_body(&note.body).unwrap(),
            r.headers["x-proxeny-control-seq"]
                .to_str()
                .unwrap()
                .to_owned(),
        )
    }

    pub fn leaves(&self) -> Vec<StateLeaf> {
        let size = self.head().tree_size;
        if size == 0 {
            return vec![];
        }
        state_log::parse_data_tile(
            self.get(&format!("tile/data/000.p/{size}"), &[], 200)
                .binary(),
        )
        .unwrap()
    }

    pub fn control(
        &self,
        id: &DeploymentId,
        path: &str,
        op: &Value,
        body: &Value,
        status: u16,
    ) -> Value {
        let (head, seq) = self.control_head();
        let mut op = op.clone();
        if matches!(op[0].as_str(), Some("freeze" | "unfreeze")) {
            op.as_array_mut().unwrap().push(Value::String(seq));
        }
        let signed = json!([
            "proxeny-operator-control-v2",
            id,
            head.tree_size.to_string(),
            head.root_hash,
            op
        ]);
        self.post(
            path,
            body,
            &[("x-proxeny-operator-sig", &sig(2, &signed).to_hex())],
            status,
        )
    }
}
