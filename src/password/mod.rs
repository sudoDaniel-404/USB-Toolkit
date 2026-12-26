pub mod generator;
pub mod hash;
pub mod strength;

use crate::cli::PasswordCmd;
use crate::error::ToolResult;
use crate::output::{Finding, Report, Severity};

pub fn handle(cmd: PasswordCmd) -> ToolResult<Report> {
    match cmd {
        PasswordCmd::Generate {
            length,
            count,
            no_symbols,
            no_digits,
        } => {
            let mut report = Report::new(
                "password::generate",
                format!("{count} password(s), length {length}"),
            );
            let opts = generator::GenOptions {
                length,
                use_symbols: !no_symbols,
                use_digits: !no_digits,
            };
            for i in 0..count {
                let pw = generator::generate(&opts);
                report.push(
                    Finding::new(Severity::Info, format!("Password #{}", i + 1), "")
                        .with_evidence(pw),
                );
            }
            Ok(report)
        }
        PasswordCmd::Strength { password } => Ok(strength::analyze(&password)),
        PasswordCmd::Hash { password } => {
            let mut report = Report::new("password::hash", "<password>");
            let h = hash::hash_password(&password)?;
            report.push(Finding::new(Severity::Info, "Argon2id hash", "Store this string; it includes the salt and parameters needed to verify later.").with_evidence(h));
            Ok(report)
        }
        PasswordCmd::Verify { password, hash } => {
            let mut report = Report::new("password::verify", "<password>");
            let ok = hash::verify_password(&password, &hash)?;
            if ok {
                report.push(Finding::new(
                    Severity::Info,
                    "Match",
                    "The password matches the given hash.",
                ));
            } else {
                report.push(Finding::new(
                    Severity::High,
                    "No match",
                    "The password does NOT match the given hash.",
                ));
            }
            Ok(report)
        }
    }
}
