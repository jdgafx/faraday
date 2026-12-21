use std::fmt;

/// Exit code mandated for every fail-closed abort across Faraday.
pub const EXIT_FAIL_CLOSED: i32 = 103;

/// Default home directory name under `$HOME` when neither `--home` nor `FARADAY_HOME` is provided.
pub const DEFAULT_HOME_DIR_NAME: &str = ".faraday";

#[derive(Debug, thiserror::Error)]
pub enum FaradayError {
    #[error("fail-closed ({EXIT_FAIL_CLOSED}): {0}")]
    FailClosed(String),

    #[error("policy error: {0}")]
    Policy(String),

    #[error("sandbox error: {0}")]
    Sandbox(String),

    #[error("wire/proxy error: {0}")]
    Wire(String),

    #[error("receipt/crypto error: {0}")]
    Crypto(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl FaradayError {
    pub fn fail_closed(msg: impl fmt::Display) -> Self {
        Self::FailClosed(msg.to_string())
    }

    pub fn exit_code(&self) -> i32 {
        EXIT_FAIL_CLOSED
    }
}

pub type Result<T> = std::result::Result<T, FaradayError>;
