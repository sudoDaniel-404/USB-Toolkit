//! Centralized error type for USB-Toolkit.
//!
//! Every module returns `Result<T, ToolError>` so the top-level CLI dispatcher
//! can print a single, consistent error format and set a non-zero exit code,
//! instead of each module inventing its own error style.

use std::fmt;

#[derive(Debug)]
pub enum ToolError {
    Io(std::io::Error),
    Parse(String),
    Network(String),
    NotFound(String),
    InvalidInput(String),
    Unsupported(String),
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ToolError::Io(e) => write!(f, "I/O error: {e}"),
            ToolError::Parse(s) => write!(f, "parse error: {s}"),
            ToolError::Network(s) => write!(f, "network error: {s}"),
            ToolError::NotFound(s) => write!(f, "not found: {s}"),
            ToolError::InvalidInput(s) => write!(f, "invalid input: {s}"),
            ToolError::Unsupported(s) => write!(f, "unsupported: {s}"),
        }
    }
}

impl std::error::Error for ToolError {}

impl From<std::io::Error> for ToolError {
    fn from(e: std::io::Error) -> Self {
        ToolError::Io(e)
    }
}

pub type ToolResult<T> = Result<T, ToolError>;
