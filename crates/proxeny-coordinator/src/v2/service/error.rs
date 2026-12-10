use super::AppendFreeze;
use proxeny_core::{
    Rejection,
    v2::state::{ApplyError, AuditAlarm},
};
use std::fmt;

#[derive(Debug)]
pub enum ServiceError {
    Rejected(Rejection),
    Audit(AuditAlarm),
    Frozen(AppendFreeze),
    RateLimited { retry_after_secs: u64 },
    Storage(rusqlite::Error),
    Io(std::io::Error),
    Inconsistent(&'static str),
}

pub type Result<T> = std::result::Result<T, ServiceError>;

impl ServiceError {
    pub const fn status(&self) -> u16 {
        match self {
            Self::Rejected(r) => r.status,
            Self::Audit(_) | Self::Frozen(_) => 503,
            Self::RateLimited { .. } => 429,
            Self::Storage(_) | Self::Io(_) | Self::Inconsistent(_) => 500,
        }
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ServiceError {}
impl From<Rejection> for ServiceError {
    fn from(r: Rejection) -> Self {
        Self::Rejected(r)
    }
}

impl From<ApplyError> for ServiceError {
    fn from(e: ApplyError) -> Self {
        match e {
            ApplyError::Rejected(r) => r.into(),
            ApplyError::CompromiseAlarm(a) => Self::Audit(a),
        }
    }
}

impl From<rusqlite::Error> for ServiceError {
    fn from(e: rusqlite::Error) -> Self {
        match &e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Rejection::new(409, "Database constraint conflict")
                    .with_code("constraint_conflict")
                    .into()
            }
            rusqlite::Error::QueryReturnedNoRows => Rejection::new(404, "Record not found").into(),
            _ => Self::Storage(e),
        }
    }
}

impl From<std::io::Error> for ServiceError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for ServiceError {
    fn from(_: serde_json::Error) -> Self {
        Rejection::bad("Invalid JSON record").into()
    }
}

pub(super) fn invalid(s: &'static str) -> ServiceError {
    Rejection::bad(s).into()
}
