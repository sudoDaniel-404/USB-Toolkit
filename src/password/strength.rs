//! Password strength estimation.
//!
//! This is a defensive hygiene tool (tells the user how weak their own
//! password is), not a cracking tool. It does not attempt to guess or crack
//! anything; it only analyzes the single password given to it.

use crate::output::{Finding, Report, Severity};

/// A short list of extremely common passwords. Not exhaustive by design -
/// a full rockyou-style wordlist is a cracking wordlist, which is out of
/// scope for a hygiene checker. This catches the most obviously bad cases.
const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "123456",
    "123456789",
    "qwerty",
    "abc123",
    "111111",
    "password1",
    "12345678",
    "letmein",
    "iloveyou",
    "admin",
    "welcome",
    "monkey",
    "login",
    "princess",
    "qwerty123",
    "solo",
    "passw0rd",
    "starwars",
    "dragon",
    "football",
    "baseball",
    "123123",
    "trustno1",
];

pub fn estimate_entropy_bits(password: &str) -> f64 {
    let mut pool: usize = 0;
    let has_lower = password.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = password.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = password.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = password
        .bytes()
        .any(|b| !b.is_ascii_alphanumeric() && b.is_ascii_graphic());
    let has_other = !password.is_ascii();

    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 33;
    }
    if has_other {
        // Conservative estimate for non-ASCII (unicode) characters.
        pool += 100;
    }
    if pool == 0 {
        return 0.0;
    }

    (password.chars().count() as f64) * (pool as f64).log2()
}

fn has_long_sequential_run(password: &str) -> bool {
    let bytes: Vec<u8> = password.bytes().collect();
    if bytes.len() < 4 {
        return false;
    }
    for w in bytes.windows(4) {
        let ascending = w.windows(2).all(|p| p[1] as i16 - p[0] as i16 == 1);
        let descending = w.windows(2).all(|p| p[0] as i16 - p[1] as i16 == 1);
        let repeated = w.windows(2).all(|p| p[0] == p[1]);
        if ascending || descending || repeated {
            return true;
        }
    }
    false
}

/// Analyze a single password and return a `Report` describing its strength.
/// The password itself is never echoed back in the report (only metrics
/// about it), so this report is safe to log, export as JSON, or share.
pub fn analyze(password: &str) -> Report {
    let mut report = Report::new("password::strength", "<password>");
    let len = password.chars().count();
    let entropy = estimate_entropy_bits(password);
    let lower = password.to_lowercase();

    report.push(
        Finding::new(Severity::Info, "Length", format!("{len} characters"))
            .with_evidence(format!("{len}")),
    );
    report.push(
        Finding::new(Severity::Info, "Estimated entropy", format!("{entropy:.1} bits (rough estimate assuming random selection from the detected character classes)"))
            .with_evidence(format!("{entropy:.1}")),
    );

    if len < 8 {
        report.push(Finding::new(
            Severity::High,
            "Too short",
            "Passwords under 8 characters are crackable in seconds by offline attacks against common hash types.",
        ));
    } else if len < 12 {
        report.push(Finding::new(
            Severity::Medium,
            "Short",
            "12+ characters is recommended as a baseline for new passwords.",
        ));
    }

    if COMMON_PASSWORDS.iter().any(|&c| lower == c) {
        report.push(Finding::new(
            Severity::Critical,
            "Matches a known common password",
            "This exact password appears on common-password lists and will be tried first by any attacker.",
        ));
    }

    if has_long_sequential_run(password) {
        report.push(Finding::new(
            Severity::Medium,
            "Contains a sequential or repeated run",
            "Runs like 'abcd', '1234', or 'aaaa' are guessed early by pattern-aware crackers.",
        ));
    }

    let classes = [
        password.bytes().any(|b| b.is_ascii_lowercase()),
        password.bytes().any(|b| b.is_ascii_uppercase()),
        password.bytes().any(|b| b.is_ascii_digit()),
        password.bytes().any(|b| !b.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|&&x| x)
    .count();

    if classes <= 1 {
        report.push(Finding::new(
            Severity::High,
            "Single character class",
            "Using only one type of character (e.g. only lowercase letters) drastically reduces the search space.",
        ));
    }

    if entropy < 28.0 {
        report.push(Finding::new(
            Severity::Critical,
            "Overall strength: Very Weak",
            "Crackable in well under a day offline.",
        ));
    } else if entropy < 36.0 {
        report.push(Finding::new(
            Severity::High,
            "Overall strength: Weak",
            "Crackable within days to weeks offline.",
        ));
    } else if entropy < 60.0 {
        report.push(Finding::new(
            Severity::Medium,
            "Overall strength: Reasonable",
            "Resistant to casual attacks, but below best-practice targets for high-value accounts.",
        ));
    } else if entropy < 80.0 {
        report.push(Finding::new(
            Severity::Low,
            "Overall strength: Strong",
            "Good for most purposes.",
        ));
    } else {
        report.push(Finding::new(
            Severity::Info,
            "Overall strength: Very Strong",
            "Suitable for high-value secrets.",
        ));
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_password_zero_entropy() {
        assert_eq!(estimate_entropy_bits(""), 0.0);
    }

    #[test]
    fn common_password_flagged_critical() {
        let r = analyze("password1");
        assert!(r.findings.iter().any(|f| f.severity == Severity::Critical));
    }

    #[test]
    fn strong_random_password_not_flagged_critical() {
        let r = analyze("xQ7#mK2$pL9@vR4!");
        assert!(!r.findings.iter().any(|f| f.severity == Severity::Critical));
    }

    #[test]
    fn sequential_run_detected() {
        assert!(has_long_sequential_run("abcd1234"));
        assert!(!has_long_sequential_run("xQ7mK2pL"));
    }
}
