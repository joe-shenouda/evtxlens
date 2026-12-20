pub mod analysis;
pub mod model;
pub mod reader;
pub mod sigma;

use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn discover_evtx_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            !matches!(
                e.file_name().to_str(),
                Some(".git" | "target" | "node_modules")
            )
        })
        .flatten()
    {
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("evtx"))
                .unwrap_or(false)
        {
            files.push(p.to_path_buf());
        }
    }
    files.sort();
    files
}
