//! HTTP transport for the v2 protocol. Proof and wrap uploads retain their wire bytes.
//!
//! Join and wrap bodies use the core wire formats. Persona claims send the canonical proof
//! blob with slot (0 or 1), public key and signature in the three X-Proxeny-Persona headers.
//! Gated requests carry a hex read token or a JSON-encoded PowSubmission in X-Proxeny-PoW.
//! Wrap uploads can present a covering witnessed note as base64 in X-Proxeny-Checkpoint.
//! Omitting it selects the latest checkpoint meeting its witness threshold.
//! Governance and moderation envelopes carry the same authorization arrays as retained log
//! evidence. Bootstrap and reseed encode binary leaves and blob bodies as hex.
//!
//! Operator commands require X-Proxeny-Operator-Sig, the checkpoint key's Ed25519 signature
//! over canonical JSON `["proxeny-operator-control-v2", deployment, decimal_size, root, action]`.
//! Witness-transition controls sign `["freeze","witness_transition",decimal_seq]` or `["unfreeze","witness_transition",decimal_seq]`.
//! Read the sequence from X-Proxeny-Control-Seq on the same /checkpoint/head response.
//! Activation signs `["activate",epoch]`. Gateway and enrollment controls sign `["gateway-config",config]` or `["seal",epoch]`.
use super::{
    MultiTenantV2Registry, ServiceError, V2Node,
    service::{self, Result},
};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{RawPathParams, Request, State, rejection::RawPathParamsRejection},
    http::{HeaderMap, HeaderValue, Method, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{MethodRouter, any},
};
use proxeny_core::{
    Rejection,
    crypto::DeploymentId,
    v2::{
        pow::RouteBodyClass,
        types::{Epoch, LogSeq, Sha256Digest},
    },
};
use serde_json::{Value, from_value, json};
use std::{collections::HashMap, sync::Arc};

mod admissions;
mod community;
mod governance;
mod log;
mod wire;
use wire::{Call, error, fail, json_reply, octets, ok, sequence};

#[derive(Clone)]
enum Tenants {
    Single(Arc<V2Node>),
    Multiple(Arc<MultiTenantV2Registry>),
}

impl Tenants {
    fn resolve(&self, call: &Call) -> Result<Arc<V2Node>> {
        let header = call.header("x-proxeny-deployment")?;
        let path = call.params.get("deployment").map(String::as_str);
        if matches!((header, path), (Some(h), Some(p)) if h != p) {
            return Err(fail(400, "Conflicting deployment selectors"));
        }
        let id = path
            .or(header)
            .map(str::parse::<DeploymentId>)
            .transpose()?;
        match self {
            Self::Single(node) => {
                if id.is_some_and(|id| id != node.status().0) {
                    return Err(fail(404, "Unknown deployment"));
                }
                Ok(Arc::clone(node))
            }
            Self::Multiple(registry) => {
                registry.get(&id.ok_or_else(|| fail(400, "Missing deployment"))?)
            }
        }
    }
}

pub fn router(node: Arc<V2Node>, client_origin: String) -> anyhow::Result<Router> {
    build(Tenants::Single(node), client_origin)
}

pub fn multi_tenant_router(
    registry: Arc<MultiTenantV2Registry>,
    client_origin: String,
) -> anyhow::Result<Router> {
    build(Tenants::Multiple(registry), client_origin)
}

pub fn validate_client_origin(origin: &str) -> anyhow::Result<()> {
    let url = url::Url::parse(origin)?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == origin,
        "Expected canonical client origin"
    );
    Ok(())
}

fn build(tenants: Tenants, origin: String) -> anyhow::Result<Router> {
    validate_client_origin(&origin)?;
    let endpoints = routes();
    let mut app = Router::new();
    if matches!(tenants, Tenants::Multiple(_)) {
        app = app.nest("/v2/t/{deployment}", endpoints.clone());
    }
    Ok(app
        .nest("/v2", endpoints)
        .with_state(tenants)
        .fallback(|| async { error(&fail(404, "Unknown route")) })
        .layer(middleware::from_fn_with_state(
            HeaderValue::try_from(origin)?,
            wire::secure,
        )))
}

type Handler = fn(&V2Node, &Call) -> Result<Response>;

#[derive(Clone, Copy)]
enum Target {
    Health,
    Tenant(Handler),
}

impl Target {
    fn dispatch(self, tenants: &Tenants, c: &Call) -> Result<Response> {
        let handle = match self {
            Self::Health => {
                if matches!(tenants, Tenants::Multiple(_))
                    && !c.params.contains_key("deployment")
                    && c.header("x-proxeny-deployment")?.is_none()
                {
                    return Ok(json_reply(&json!({"ok":true,"service":"coordinator"})));
                }
                log::health
            }
            Self::Tenant(handle) => handle,
        };
        let node = tenants.resolve(c)?;
        handle(&node, c)
    }
}

#[derive(Clone, Copy)]
enum Input {
    Read,
    EmptyCommand,
    Json(RouteBodyClass),
}

impl Input {
    const fn method(self) -> Method {
        match self {
            Self::Read => Method::GET,
            Self::Json(_) | Self::EmptyCommand => Method::POST,
        }
    }

    const fn body_class(self) -> RouteBodyClass {
        match self {
            Self::Json(class) => class,
            Self::Read | Self::EmptyCommand => RouteBodyClass::Standard,
        }
    }
}

fn routes() -> Router<Tenants> {
    use RouteBodyClass::{Standard, Wraps};
    let read = |h| endpoint(Input::Read, Target::Tenant(h));
    let write = |h| endpoint(Input::Json(Standard), Target::Tenant(h));
    let large = |h| endpoint(Input::Json(Wraps), Target::Tenant(h));
    let command = |h| endpoint(Input::EmptyCommand, Target::Tenant(h));
    let epochs = Router::new()
        .route("/pow-params", read(community::pow))
        .route("/claim", write(admissions::claim))
        .route("/claim/ack", write(admissions::ack))
        .route("/direct-admit", write(admissions::direct))
        .route("/direct-admit/{hash}", read(admissions::get_direct))
        .route("/migration-wraps", large(admissions::migration))
        .route("/migration-wraps/{page}", read(admissions::get_migration))
        .route("/join", write(community::join))
        .route("/seal", command(governance::seal))
        .route("/persona-claims", write(community::claim))
        .route("/persona-names", write(community::name))
        .route("/activate", command(governance::activate))
        .route("/wraps", large(community::upload))
        .route("/wraps/delete", write(community::delete))
        .route("/wraps/{page}", read(community::page))
        .route("/wrap-bitmap", read(community::bitmap))
        .route("/content/{kind}", read(community::read))
        .route("/intros/deposit", write(community::intro_deposit))
        .route("/intros/accept", write(community::intro_accept))
        .route("/intros/ack", write(community::intro_ack))
        .route("/intros/cancel", write(community::intro_cancel))
        .route("/intros/list", write(community::intro_list));
    Router::new()
        .route("/health", endpoint(Input::Read, Target::Health))
        .route("/checkpoint", read(log::checkpoint))
        .route("/checkpoint/head", read(log::head))
        .route("/checkpoints/{tree_size}", read(log::checkpoint_at))
        .route("/bootstrap.json", read(log::bootstrap))
        .route("/bootstrap", read(log::bootstrap))
        .route("/tile/{*tile_path}", read(log::tile))
        .route("/blobs/{digest}", read(log::blob))
        .route("/state-log/evidence/{seq}", read(log::evidence))
        .route("/state-log/cosign", write(log::cosign))
        .route("/state-log/unfreeze", write(governance::unfreeze))
        .route("/state-log/freeze", write(governance::freeze))
        .route("/state-log/reseed", large(log::reseed))
        .route("/governance", large(governance::submit))
        .route("/moderation", write(governance::moderate))
        .route("/mod-accept", write(governance::accept))
        .route("/gateway-config", write(governance::gateway))
        .route("/invites", write(admissions::invite))
        .route("/content/{kind}", write(community::create))
        .route(
            "/content/{kind}/anonymous",
            write(community::create_anonymous),
        )
        .route("/content/polls/vote", write(community::vote))
        .nest("/epochs/{epoch}", epochs)
}

fn endpoint(input: Input, target: Target) -> MethodRouter<Tenants> {
    any(
        move |State(tenants): State<Tenants>,
              params: std::result::Result<RawPathParams, RawPathParamsRejection>,
              request: Request| {
            let method = input.method();
            async move {
                if request.method() == Method::OPTIONS {
                    return wire::preflight(request.headers(), &method)
                        .unwrap_or_else(|e| error(&e));
                }
                if request.method() != method {
                    return error(&fail(405, "Method is not allowed"));
                }
                let Ok(params) = params else {
                    return error(&fail(400, "Invalid path parameter"));
                };
                let call = match Call::read(params, request, input).await {
                    Ok(call) => call,
                    Err(e) => return error(&e),
                };
                wire::blocking_response(move || {
                    target
                        .dispatch(&tenants, &call)
                        .unwrap_or_else(|e| error(&e))
                })
                .await
            }
        },
    )
}
