//! Password hashing via Argon2id (the `argon2` crate - RustCrypto).
//!
//! Never hand-roll password hashing. Argon2id is the current OWASP
//! recommendation for password storage; this module is a thin, honest
//! wrapper so the CLI can hash/verify without touching crypto internals.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::rngs::OsRng;

use crate::error::{ToolError, ToolResult};

/// Hash a password, returning the full PHC-format string (includes the
/// algorithm, version, parameters, and salt - everything `verify` needs).
pub fn hash_password(password: &str) -> ToolResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ToolError::InvalidInput(format!("hashing failed: {e}")))
}

/// Verify a password against a previously produced PHC hash string.
pub fn verify_password(password: &str, hash: &str) -> ToolResult<bool> {
    let parsed = PasswordHash::new(hash)
        .map_err(|e| ToolError::InvalidInput(format!("not a valid Argon2/PHC hash string: {e}")))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_then_verify_roundtrip() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password("correct horse battery staple", &h).unwrap());
    }

    #[test]
    fn wrong_password_fails_verification() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(!verify_password("wrong password", &h).unwrap());
    }

    #[test]
    fn two_hashes_of_same_password_differ() {
        // Different random salts -> different output, even for the same input.
        let a = hash_password("same input").unwrap();
        let b = hash_password("same input").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn garbage_hash_string_is_rejected_not_panicking() {
        assert!(verify_password("x", "not-a-real-hash").is_err());
    }
}
