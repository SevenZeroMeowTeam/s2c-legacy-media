use std::fs;
use std::path::{Path, PathBuf};

use crate::util::human_bytes;

/// Artefacts that carry the build machine's identity. Removing them is what makes a
/// captured image reusable instead of a fingerprint of whoever built it.
const FINGERPRINT_PATHS: &[&str] = &[
    "Windows\\Panther",
    "Windows\\System32\\Sysprep\\Panther",
    "Windows\\INF\\setupapi.offline.log",
    "Windows\\INF\\setupapi.dev.log",
    "Windows\\setupact.log",
    "Windows\\setuperr.log",
    "unattend.xml",
    "sysprep_unattend.xml",
    "Windows\\Temp",
    "PerfLogs",
];

#[derive(Debug)]
pub struct Finding {
    pub path: PathBuf,
    pub size: u64,
    pub is_dir: bool,
}

pub fn scan(root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for rel in FINGERPRINT_PATHS {
        let p = match join_all(root, rel) {
            Some(p) => p,
            None => continue,
        };
        let meta = match p.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let is_dir = meta.is_dir();
        let size = if is_dir { dir_size(&p) } else { meta.len() };
        out.push(Finding { path: p, size, is_dir });
    }
    out
}

fn join_all(root: &Path, rel: &str) -> Option<PathBuf> {
    join_all_inner(root, rel).ok()
}

fn join_all_inner(root: &Path, rel: &str) -> Result<PathBuf, String> {
    crate::plan::join_checked(root, rel)
}

pub fn dir_size(p: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![p.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd.flatten() {
            let path = entry.path();
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => stack.push(path),
                Ok(m) => total += m.len(),
                Err(_) => {}
            }
        }
    }
    total
}

/// Looks for a literal token inside small text-ish files under the given directories.
/// Bounded on purpose: a full-image byte scan of 125k paths is not something to do blind.
pub fn find_token(root: &Path, dirs: &[&str], token: &str, max_file: u64) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let needle = token.as_bytes();
    for d in dirs {
        let base = match join_all(root, d) {
            Some(p) => p,
            None => continue,
        };
        let mut stack = vec![base];
        while let Some(dir) = stack.pop() {
            let rd = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(_) => continue,
            };
            for e in rd.flatten() {
                let p = e.path();
                let m = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                if m.is_dir() {
                    stack.push(p);
                    continue;
                }
                if m.len() == 0 || m.len() > max_file {
                    continue;
                }
                if !looks_texty(&p) {
                    continue;
                }
                if let Ok(bytes) = fs::read(&p) {
                    if bytes.windows(needle.len()).any(|w| w == needle) {
                        hits.push(p);
                    }
                }
            }
        }
    }
    hits
}

fn looks_texty(p: &Path) -> bool {
    matches!(
        p.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()),
        Some(ext) if matches!(
            ext.as_str(),
            "xml" | "txt" | "log" | "inf" | "json" | "reg" | "ini" | "cmd" | "ps1"
        )
    )
}

pub fn apply_removals(findings: &[Finding]) -> (usize, u64, Vec<String>) {
    let mut removed = 0usize;
    let mut bytes = 0u64;
    let mut errors = Vec::new();
    for f in findings {
        let res = if f.is_dir {
            fs::remove_dir_all(&f.path).map_err(|e| e.to_string())
        } else {
            fs::remove_file(&f.path).map_err(|e| e.to_string())
        };
        match res {
            Ok(_) => {
                removed += 1;
                bytes += f.size;
            }
            Err(e) => errors.push(format!("{}: {e}", f.path.display())),
        }
    }
    (removed, bytes, errors)
}

pub fn summary(findings: &[Finding]) -> String {
    let total: u64 = findings.iter().map(|f| f.size).sum();
    format!("{} artefacts, {}", findings.len(), human_bytes(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scrub_list_is_image_relative_and_cannot_point_outside() {
        // FINGERPRINT_PATHS is the delete list; if one of them ever grows a `..` the --apply run would
        // remove files outside the mounted image.
        let root = Path::new("F:/image");
        for rel in FINGERPRINT_PATHS {
            assert!(join_all_inner(root, rel).is_ok(), "{rel} rejected");
            assert!(join_all_inner(root, rel).unwrap().starts_with(root), "{rel} escaped");
        }
        assert!(join_all(root, "..\\Windows").is_none());
        assert!(join_all(root, "C:\\Windows").is_none());
        assert!(join_all(root, "").is_none());
    }

    #[test]
    fn the_summary_counts_files_and_directories_together() {
        let f = |size: u64, is_dir: bool| Finding { path: PathBuf::from("x"), size, is_dir };
        assert_eq!(summary(&[]), "0 artefacts, 0 B");
        assert_eq!(summary(&[f(512, false)]), "1 artefacts, 512 B");
        assert_eq!(summary(&[f(1 << 20, true), f(1 << 19, false)]), "2 artefacts, 1.50 MiB");
    }

    #[test]
    fn dir_size_of_a_missing_path_is_zero_rather_than_a_panic() {
        assert_eq!(dir_size(Path::new("F:/definitely/not/here")), 0);
    }
}
