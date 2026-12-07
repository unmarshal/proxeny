pub mod crypto;
pub mod groth16;
pub mod protocol;
pub mod tree;
pub mod v2;

#[derive(Debug, PartialEq, Eq)]
pub struct Rejection {
    pub status: u16,
    pub message: &'static str,
}

impl Rejection {
    pub const fn new(status: u16, message: &'static str) -> Self {
        Self { status, message }
    }

    pub const fn bad(message: &'static str) -> Self {
        Self::new(400, message)
    }
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for Rejection {}
