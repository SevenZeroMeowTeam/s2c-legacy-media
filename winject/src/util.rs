use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::sha256::{to_hex, Sha256};

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(to_hex(&h.finalize()))
}

/// Runs a program, returning stdout on success. Windows system tools answer in the
/// console codepage, so `/English` is passed wherever a supported tool accepts it.
pub fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("spawn {program} failed: {e}"))?;
    let stdout = decode(&out.stdout);
    let stderr = decode(&out.stderr);
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "{program} exited with {}: {}",
            out.status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".into()),
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            }
        ))
    }
}

/// UTF-8 when the tool was kind enough, else GBK-ish fallback that keeps ASCII paths intact.
fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            // Strip invalid sequences; identifiers we parse are ASCII anyway.
            let mut s = String::with_capacity(bytes.len());
            let mut rest = bytes;
            loop {
                match std::str::from_utf8(rest) {
                    Ok(valid) => {
                        s.push_str(valid);
                        break;
                    }
                    Err(e) => {
                        let valid = e.valid_up_to();
                        s.push_str(&String::from_utf8_lossy(&rest[..valid]));
                        let skip = e.error_len().unwrap_or(1);
                        rest = &rest[valid + skip..];
                    }
                }
            }
            s
        }
    }
}

pub fn ensure_dir(path: &Path) -> Result<(), String> {
    if !path.exists() {
        fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Copies src to dst, saving the previous dst under backup_root the first time.
/// Returns the backup path if one was made.
pub fn copy_with_backup(
    src: &Path,
    dst: &Path,
    backup_root: &Path,
    image_root: &Path,
) -> Result<Option<PathBuf>, String> {
    let mut backed_up: Option<PathBuf> = None;
    if dst.exists() {
        let rel = dst
            .strip_prefix(image_root)
            .unwrap_or(dst.as_ref())
            .to_path_buf();
        let bak = backup_root.join(&rel);
        ensure_dir(bak.parent().unwrap_or(backup_root))?;
        fs::copy(dst, &bak).map_err(|e| format!("{}: {e}", dst.display()))?;
        backed_up = Some(bak);
    }
    ensure_dir(dst.parent().unwrap_or(Path::new(".")))?;
    // Copy through a temp name so a failure cannot leave a half-written system file.
    let tmp = dst.with_extension("winject-tmp");
    fs::copy(src, &tmp).map_err(|e| format!("{}: {e}", src.display()))?;
    if dst.exists() {
        fs::remove_file(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    }
    fs::rename(&tmp, dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    Ok(backed_up)
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn now_stamp() -> String {
    // No chrono dependency: ask the OS for a sortable local timestamp.
    let out = Command::new("cmd.exe")
        .args(["/C", "echo %date% %time%"])
        .output();
    match out {
        Ok(o) => decode(&o.stdout).trim().to_string(),
        Err(_) => "unknown".to_string(),
    }
}

pub fn human_bytes(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{:.2} GiB", n as f64 / (1u64 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:.2} MiB", n as f64 / (1u64 << 20) as f64)
    } else {
        format!("{n} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_windows_path_survives_json_escaping() {
        // The report is JSON but every value in it is a Windows path, so the backslash is the case that
        // has to be right; an unescaped one silently eats the next character.
        assert_eq!(json_escape(r"F:\s2c\out\A.dll"), r"F:\\s2c\\out\\A.dll");
        assert_eq!(json_escape("say \"hi\"\ttab\nnl\rcr"), "say \\\"hi\\\"\\ttab\\nnl\\rcr");
        assert_eq!(json_escape("bell\x07"), "bell\\u0007");
        assert_eq!(json_escape("plain 目录"), "plain 目录");
        assert_eq!(json_escape(""), "");
    }

    #[test]
    fn byte_sizes_are_read_off_a_console() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1 << 20), "1.00 MiB");
        assert_eq!(human_bytes((1u64 << 30) + (1u64 << 29)), "1.50 GiB");
    }

    #[test]
    fn a_console_answer_in_another_codepage_keeps_its_ascii() {
        // UTF-8 when the tool was kind; otherwise the invalid bytes are dropped but the ASCII identifiers
        // reg.exe prints stay in order, because that is all the parsers look at.
        assert_eq!(decode(b"HKLM\\WINJECT_1_0\n"), "HKLM\\WINJECT_1_0\n");
        let gbk = vec![b'S', 0xce, 0xf1, b'O', b'K'];   // ASCII around a GBK pair (U+97F3 in GBK)
        assert_eq!(decode(&gbk), "SOK");
        assert_eq!(decode(b"\xff\xfe"), "");
        assert_eq!(decode(b""), "");
    }

    #[test]
    fn hashing_a_file_matches_hashing_its_bytes() {
        // The streaming path uses a 1 MiB buffer, so a file has to cross at least two of those blocks
        // before the test says anything about the loop.
        let mut bytes = vec![0x5au8; (1 << 20) + 7];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = b.wrapping_add((i % 251) as u8);
        }
        let dir = std::env::temp_dir().join(format!("winject-util-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let f = dir.join("blob.bin");
        fs::write(&f, &bytes).expect("write");
        let got = sha256_file(&f).expect("hash");
        assert_eq!(got, crate::sha256::digest_hex(&bytes));
        assert_eq!(got.len(), 64);
        let _ = fs::remove_dir_all(&dir);
    }
}
