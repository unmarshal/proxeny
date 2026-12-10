pub mod crypto;
pub mod groth16;
pub mod v2;

#[derive(Debug, PartialEq, Eq)]
pub struct Rejection {
    pub status: u16,
    pub message: &'static str,
    pub code: Option<&'static str>,
}

impl Rejection {
    pub const fn new(status: u16, message: &'static str) -> Self {
        Self {
            status,
            message,
            code: None,
        }
    }

    pub const fn bad(message: &'static str) -> Self {
        Self::new(400, message)
    }

    #[must_use]
    pub const fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for Rejection {}
