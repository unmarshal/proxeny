use super::*;
use axum::{body::to_bytes, http::StatusCode};
use http_body_util::LengthLimitError;
use proxeny_core::{
    crypto::{canonical_decimal, unhex},
    v2::pow::{CallerCredential, PowSubmission},
};
use std::{error::Error, time::Duration};
use tokio::task;

const HEADERS: &str = concat!(
    "Content-Type, X-Proxeny-Read-Token, X-Proxeny-PoW, X-Proxeny-Deployment, ",
    "X-Proxeny-Persona-Slot, X-Proxeny-Persona-Key, X-Proxeny-Persona-Sig, ",
    "X-Proxeny-Operator-Sig, X-Proxeny-Checkpoint"
);

pub(super) struct Call {
    pub params: HashMap<String, String>,
    query: Option<String>,
    headers: HeaderMap,
    pub body: Bytes,
}

impl Call {
    pub async fn read(params: RawPathParams, request: Request, input: Input) -> Result<Self> {
        let (parts, body) = request.into_parts();
        let body = tokio::time::timeout(
            Duration::from_secs(15),
            to_bytes(body, input.body_class().max_body_bytes()),
        )
        .await
        .map_err(|_| fail(408, "Body timed out"))?
        .map_err(|e| {
            if e.source().is_some_and(<dyn Error>::is::<LengthLimitError>) {
                fail(413, "Body too large")
            } else {
                fail(400, "Invalid body")
            }
        })?;
        let call = Self {
            params: params
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            query: parts.uri.query().map(str::to_owned),
            headers: parts.headers,
            body,
        };
        if let Some(tile) = call.params.get("tile_path")
            && !parts.uri.path().ends_with(&format!("/tile/{tile}"))
        {
            return Err(fail(400, "Noncanonical tile path"));
        }
        if matches!(input, Input::EmptyCommand) && call.body.is_empty() {
            return Ok(call);
        }
        if parts.method == Method::POST {
            let mime = call
                .header("content-type")?
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            if !mime.eq_ignore_ascii_case("application/json") {
                return Err(fail(415, "Expected application/json"));
            }
        }
        if matches!(input, Input::EmptyCommand) && call.json()? != json!({}) {
            return Err(fail(400, "Expected an empty command"));
        }
        Ok(call)
    }

    pub fn param(&self, key: &str) -> &str {
        &self.params[key]
    }

    pub fn epoch(&self) -> Result<Epoch> {
        Ok(Epoch::new(decimal(self.param("epoch"))?)?)
    }

    pub fn query_page(&self) -> Result<usize> {
        match self.query.as_deref() {
            None => Ok(0),
            Some(query) => page_index(
                query
                    .strip_prefix("page=")
                    .ok_or_else(|| fail(400, "Expected page query"))?,
            ),
        }
    }

    pub fn json(&self) -> Result<Value> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    pub fn header(&self, key: &str) -> Result<Option<&str>> {
        single(&self.headers, key)
    }

    pub fn credential(&self) -> Result<Credential> {
        match (
            self.header("x-proxeny-read-token")
                .map_err(|_| fail(403, "Invalid read token header"))?,
            self.header("x-proxeny-pow")
                .map_err(|_| fail(403, "Invalid work token header"))?,
        ) {
            (Some(s), None) => Ok(Credential::Token(
                unhex(s).ok_or_else(|| fail(403, "Invalid read token"))?,
            )),
            (None, Some(s)) => Ok(Credential::Pow(
                serde_json::from_str(s).map_err(|_| fail(403, "Invalid work token"))?,
            )),
            _ => Err(fail(403, "Expected one read token or work token")),
        }
    }
}

pub(super) enum Credential {
    Token([u8; 32]),
    Pow(PowSubmission),
}

impl Credential {
    pub const fn borrow(&self) -> CallerCredential<'_> {
        match self {
            Self::Token(t) => CallerCredential::ReadToken(t),
            Self::Pow(p) => CallerCredential::Pow(p),
        }
    }
}

pub(super) fn page_index(raw: &str) -> Result<usize> {
    usize::try_from(decimal(raw)?).map_err(|_| fail(400, "Invalid page"))
}

pub(super) fn decimal(s: &str) -> Result<u64> {
    if !canonical_decimal(s) {
        return Err(fail(400, "Noncanonical decimal"));
    }
    s.parse().map_err(|_| fail(400, "Invalid decimal"))
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(fail(400, "Duplicate header"));
    }
    value
        .map(HeaderValue::to_str)
        .transpose()
        .map_err(|_| fail(400, "Invalid header"))
}

pub(super) fn preflight(headers: &HeaderMap, method: &Method) -> Result<Response> {
    if single(headers, "origin")?.is_none()
        || single(headers, "access-control-request-method")? != Some(method.as_str())
    {
        return Err(fail(403, "Invalid preflight"));
    }
    if let Some(fields) = single(headers, "access-control-request-headers")? {
        for field in fields.split(',') {
            if !HEADERS
                .split(", ")
                .any(|h| h.eq_ignore_ascii_case(field.trim()))
            {
                return Err(fail(403, "Unsupported request header"));
            }
        }
    }
    Ok((
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_HEADERS, HEADERS),
            (header::ACCESS_CONTROL_ALLOW_METHODS, method.as_str()),
        ],
    )
        .into_response())
}

pub(super) async fn secure(
    State(client): State<HeaderValue>,
    req: Request,
    next: Next,
) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let mut response = if req.headers().get_all(header::ORIGIN).iter().count() > 1
        || origin.as_ref().is_some_and(|o| o != client)
    {
        error(&fail(403, "Origin is not allowed"))
    } else {
        let mut r = next.run(req).await;
        if let Some(o) = origin {
            r.headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
            r.headers_mut().insert(
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static(
                    "Retry-After, X-Proxeny-PoW-Bits, X-Proxeny-Control-Seq, X-Proxeny-Total-Pages",
                ),
            );
        }
        r
    };
    let h = response.headers_mut();
    h.insert(
        header::VARY,
        HeaderValue::from_static("Origin, X-Proxeny-Deployment"),
    );
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn with_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    response
}

pub(super) fn json_response(status: u16, value: &Value) -> Response {
    let response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(value.to_string()))
        .expect("static JSON response headers");
    with_security_headers(response)
}

pub(super) async fn blocking_response(
    work: impl FnOnce() -> Response + Send + 'static,
) -> Response {
    // Store locks, SQLite and proof verification must stay off the async workers.
    match task::spawn_blocking(work).await {
        Ok(response) => response,
        Err(err) => {
            eprintln!("Coordinator blocking worker failed: {err:#}");
            json_response(
                StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                &json!({"error": "Internal service error"}),
            )
        }
    }
}

pub(super) fn fail(code: u16, msg: &'static str) -> ServiceError {
    Rejection::new(code, msg).into()
}

pub(super) fn error(err: &ServiceError) -> Response {
    let (msg, code) = match err {
        ServiceError::Rejected(r) => (r.message, r.code),
        ServiceError::Frozen(r) => (r.as_str(), None),
        ServiceError::Audit(_) => ("Audit alarm", None),
        ServiceError::RateLimited { .. } => ("Rate limited", Some("rate_limited")),
        _ => ("Internal service error", None),
    };
    let body = match code {
        Some(c) => json!({"error": msg, "code": c}),
        None => json!({"error": msg}),
    };
    let mut r = json_response(err.status(), &body);
    if let ServiceError::RateLimited { retry_after_secs } = err {
        r.headers_mut()
            .insert(header::RETRY_AFTER, (*retry_after_secs).into());
    }
    r
}

pub(super) fn json_reply(v: &Value) -> Response {
    json_response(200, v)
}

pub(super) fn ok() -> Response {
    json_reply(&json!({"ok":true}))
}

pub(super) fn sequence(seq: LogSeq) -> Response {
    json_reply(&json!({"log_seq":seq}))
}

pub(super) fn octets(bytes: Vec<u8>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Body::from(bytes),
    )
        .into_response()
}

pub(super) fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| fail(400, "Expected string"))
}

pub(super) fn array(v: &Value) -> Result<&[Value]> {
    v.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| fail(400, "Expected array"))
}

pub(super) fn bytes(v: &Value) -> Result<Vec<u8>> {
    hex::decode(string(v)?).map_err(|_| fail(400, "Expected hex bytes"))
}

pub(super) fn payload<T: proxeny_core::v2::payloads::VerifiedJsonPayload>(v: &Value) -> Result<T> {
    use proxeny_core::v2::payloads::{canonical_json_bytes, decode_verified_json_payload};
    let raw = canonical_json_bytes(v)?;
    let digest = Sha256Digest::from_hex(&proxeny_core::crypto::digest(&raw))?;
    Ok(decode_verified_json_payload(&raw, &digest)?)
}

pub(super) fn fields(v: &Value, names: &[&str]) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| fail(400, "Expected JSON object"))?;
    if obj.keys().any(|k| !names.contains(&k.as_str())) {
        return Err(fail(400, "Unknown request field"));
    }
    Ok(())
}
