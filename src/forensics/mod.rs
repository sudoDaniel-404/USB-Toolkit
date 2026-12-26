pub mod integrity;
pub mod logs;
pub mod metadata;
pub mod signature;

use crate::cli::ForensicsCmd;
use crate::error::ToolResult;
use crate::output::Report;

pub fn handle(cmd: ForensicsCmd) -> ToolResult<Report> {
    match cmd {
        ForensicsCmd::Metadata { path } => metadata::inspect(&path),
        ForensicsCmd::Hash { path, algo } => integrity::hash_report(&path, &algo),
        ForensicsCmd::BaselineCreate { dir, output } => integrity::create_baseline(&dir, &output),
        ForensicsCmd::BaselineCheck { dir, baseline } => integrity::check_baseline(&dir, &baseline),
        ForensicsCmd::Keygen { output_prefix } => signature::keygen(&output_prefix),
        ForensicsCmd::Sign { path, key } => signature::sign(&path, &key),
        ForensicsCmd::Verify {
            path,
            signature,
            pubkey,
        } => signature::verify(&path, &signature, &pubkey),
        ForensicsCmd::Logs { path, kind } => logs::scan(&path, &kind),
    }
}
