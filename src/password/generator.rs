//! Cryptographically secure password generation.
//!
//! Uses `rand::rngs::OsRng`/`thread_rng` (OS-backed CSPRNG) via the audited
//! `rand` crate rather than a hand-rolled RNG - generating secrets is exactly
//! the kind of code that should never be reinvented.

use rand::seq::SliceRandom;
use rand::Rng;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
// Avoid characters that are commonly misread or cause quoting issues in shells:
// no backtick, no quotes, no backslash.
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>/?~";

pub struct GenOptions {
    pub length: usize,
    pub use_symbols: bool,
    pub use_digits: bool,
}

/// Generate one random password satisfying the requested character classes.
///
/// Guarantees at least one character from each *enabled* class (when the
/// length allows it), then fills the rest uniformly at random and shuffles,
/// so the guaranteed characters aren't predictably placed at fixed offsets.
pub fn generate(opts: &GenOptions) -> String {
    let mut rng = rand::thread_rng();

    let mut classes: Vec<&[u8]> = vec![LOWER, UPPER];
    if opts.use_digits {
        classes.push(DIGITS);
    }
    if opts.use_symbols {
        classes.push(SYMBOLS);
    }

    let mut alphabet: Vec<u8> = Vec::new();
    for c in &classes {
        alphabet.extend_from_slice(c);
    }

    let length = opts.length.max(classes.len()).max(1);
    let mut chars: Vec<u8> = Vec::with_capacity(length);

    // One guaranteed char per class.
    for c in &classes {
        chars.push(c[rng.gen_range(0..c.len())]);
    }
    // Fill the rest from the combined alphabet.
    while chars.len() < length {
        chars.push(alphabet[rng.gen_range(0..alphabet.len())]);
    }

    chars.shuffle(&mut rng);
    String::from_utf8(chars).expect("alphabet is ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_requested_length() {
        let p = generate(&GenOptions {
            length: 32,
            use_symbols: true,
            use_digits: true,
        });
        assert_eq!(p.len(), 32);
    }

    #[test]
    fn no_symbols_means_no_symbols() {
        for _ in 0..50 {
            let p = generate(&GenOptions {
                length: 24,
                use_symbols: false,
                use_digits: true,
            });
            assert!(p
                .bytes()
                .all(|b| LOWER.contains(&b) || UPPER.contains(&b) || DIGITS.contains(&b)));
        }
    }

    #[test]
    fn two_generated_passwords_differ() {
        let opts = GenOptions {
            length: 20,
            use_symbols: true,
            use_digits: true,
        };
        let a = generate(&opts);
        let b = generate(&opts);
        assert_ne!(
            a, b,
            "two independent generations collided - RNG likely broken"
        );
    }
}
