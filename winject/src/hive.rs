use std::fs;
use std::path::{Path, PathBuf};

use crate::plan::join_checked;
use crate::util::{ensure_dir, run};

const REG: &str = "reg.exe";

/// Maps a plan hive name onto the hive file inside an applied image.
pub fn hive_file(image_root: &Path, hive: &str) -> Result<PathBuf, String> {
    // Only the label is case-insensitive; a `USER:` path is kept as written, so a plan that says
    // `USER:documents\ntuser.dat` is not quietly rewritten to `DOCUMENTS\NTUSER.DAT`.
    let (label, tail) = match hive.split_once(':') {
        Some((head, rest)) => (head.trim().to_ascii_uppercase(), rest.trim().to_string()),
        None => (hive.trim().to_ascii_uppercase(), String::new()),
    };
    let rel = if label == "USER" {
        if tail.is_empty() {
            return Err("USER: needs a path, e.g. USER:Documents\\NTUSER.DAT".into());
        }
        tail
    } else {
        match label.as_str() {
            "SYSTEM" => "Windows\\System32\\config\\SYSTEM",
            "SOFTWARE" => "Windows\\System32\\config\\SOFTWARE",
            "DEFAULT" => "Windows\\System32\\config\\DEFAULT",
            "SAM" => "Windows\\System32\\config\\SAM",
            "SECURITY" => "Windows\\System32\\config\\SECURITY",
            "COMPONENTS" => "Windows\\System32\\config\\COMPONENTS",
            "BCD" => "boot\\BCD",
            other => {
                return Err(format!(
                    "unknown hive \"{other}\" (use SYSTEM, SOFTWARE, DEFAULT, SAM, SECURITY, COMPONENTS or USER:<path>)"
                ))
            }
        }
        .to_string()
    };
    let p = join_checked(image_root, &rel)?;
    if !p.exists() {
        return Err(format!("hive file not found: {}", p.display()));
    }
    Ok(p)
}

pub struct HiveMount {
    pub mount_point: String,
    file: PathBuf,
    pub loaded: bool,
}

static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

impl HiveMount {
    /// reg load is exclusive: a stale handle from an aborted run leaves the mount
    /// occupied, so a fresh unique subkey name is used every time.
    pub fn open(image_root: &Path, hive: &str) -> Result<Self, String> {
        let file = hive_file(image_root, hive)?;
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let pid = std::process::id();
        let mount_point = format!("HKLM\\WINJECT_{pid}_{id}");
        // The parent key must exist; HKLM always does.
        run(REG, &["load", mount_point.as_str(), &file.to_string_lossy()])
            .map_err(|e| format!("reg load {} -> {hive}: {e}", file.display()))?;
        Ok(HiveMount { mount_point, file, loaded: true })
    }

    /// Names of the direct children of a key. Used to find the real ControlSet
    /// hives, because `CurrentControlSet` inside an offline SYSTEM hive is a plain
    /// key and writing through it does not reach the set the loader selects.
    pub fn list_subkeys(&self, subkey: &str) -> Vec<String> {
        let sub = subkey.trim_start_matches('\\').trim_end_matches('\\');
        let full = if sub.is_empty() {
            self.mount_point.clone()
        } else {
            format!("{}\\{}", self.mount_point, sub)
        };
        let out = match run(REG, &["query", full.as_str()]) {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };
        // reg prints the queried key even when it was addressed as HKLM\..., so strip the
        // *queried* path, not the mount point: children of a nested key come back as
        // "...ControlSet001\Services\DiagTrack" and the mount point alone never matches them.
        let alt = match full.strip_prefix("HKLM") {
            Some(rest) => format!("HKEY_LOCAL_MACHINE{rest}"),
            None => full.clone(),
        };
        parse_children(&full, &alt, &out)
    }

    pub fn read_dword(&self, subkey: &str, name: &str) -> Option<u32> {
        let full = format!("{}\\{}", self.mount_point, subkey.trim_start_matches('\\'));
        let out = run(REG, &["query", full.as_str(), "/v", name]).ok()?;
        for line in out.lines() {
            if line.trim_start().starts_with(name) {
                if let Some(hex) = line.rsplit("0x").next() {
                    let digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                    return u32::from_str_radix(&digits, 16).ok();
                }
            }
        }
        None
    }

    /// Control sets present in a mounted SYSTEM hive, in name order.
    pub fn control_sets(&self) -> Vec<String> {
        let mut sets: Vec<String> = self
            .list_subkeys("")
            .into_iter()
            .filter(|k| is_control_set(k))
            .collect();
        sets.sort();
        sets
    }

    /// Expands a plan key path into the concrete paths that must be written.
    ///
    /// `@CS\...` is a placeholder for every ControlSetNNN in the hive, and a
    /// literal `CurrentControlSet\...` in a SYSTEM hive is treated the same way:
    /// offline, that name is a plain key rather than a link, so writing through it
    /// leaves the set the loader actually selects untouched.
    /// Returns the resolved paths plus a note explaining what was substituted.
    pub fn resolve_paths(&self, hive: &str, path: &str) -> (Vec<String>, Option<&'static str>) {
        let trim = path.trim_start_matches('\\');
        let at_cs = strip_prefix_ci(trim, "@CS").is_some();
        if !(hive.eq_ignore_ascii_case("SYSTEM") && (at_cs || strip_prefix_ci(trim, "CurrentControlSet").is_some())) {
            return (vec![path.to_string()], None);
        }
        let rest = if at_cs {
            strip_prefix_ci(trim, "@CS").unwrap_or("")
        } else {
            strip_prefix_ci(trim, "CurrentControlSet").unwrap_or("")
        };
        let sets = self.control_sets();
        if sets.is_empty() {
            // A literal CurrentControlSet can still be written, it may just be the
            // wrong set. "@CS" has no literal meaning, so nothing is written.
            let fallback = if at_cs { Vec::new() } else { vec![path.to_string()] };
            return (fallback, Some("no-controlset"));
        }
        let paths = sets
            .iter()
            .map(|s| {
                if rest.is_empty() {
                    s.clone()
                } else {
                    format!("{s}{rest}")
                }
            })
            .collect();
        (paths, Some("control-set"))
    }

    pub fn set_value(&self, subkey: &str, name: &str, reg_type: &str, data: &str) -> Result<(), String> {
        let full = format!("{}\\{}", self.mount_point, subkey.trim_start_matches('\\'));
        let data = normalize_number(reg_type, data);
        // reg add creates missing keys, which is what an injection plan expects.
        run(REG, &[
            "add",
            full.as_str(),
            "/v",
            name,
            "/t",
            reg_type,
            "/d",
            data.as_str(),
            "/f",
        ])?;
        Ok(())
    }

    /// True when the subkey or the named value is simply not there.
    pub fn value_absent(&self, subkey: &str, name: &str) -> bool {
        let full = format!("{}\\{}", self.mount_point, subkey.trim_start_matches('\\'));
        match run(REG, &["query", full.as_str(), "/v", name]) {
            Ok(_) => false,
            Err(_) => true,
        }
    }

    pub fn delete_value(&self, subkey: &str, name: &str) -> Result<(), String> {
        let full = format!("{}\\{}", self.mount_point, subkey.trim_start_matches('\\'));
        run(REG, &["delete", full.as_str(), "/v", name, "/f"]).map(|_| ())
    }

    /// Imports a .reg template, replacing %%HIVE%% with this mount point.
    pub fn import_template(&self, src: &Path, scratch_dir: &Path) -> Result<(), String> {
        let text = fs::read_to_string(src)
            .map_err(|e| format!("cannot read {}: {e}", src.display()))?;
        if !text.trim_start().starts_with("Windows Registry Editor") {
            return Err(format!("{} is not a .reg file (missing header)", src.display()));
        }
        ensure_dir(scratch_dir)?;
        let rendered = text.replace("%%HIVE%%", &self.mount_point);
        let tmp = scratch_dir.join(format!(
            "winject-{}.reg",
            src.file_stem().and_then(|s| s.to_str()).unwrap_or("patch")
        ));
        // reg.exe reads ANSI/UTF-16; write UTF-16 LE with BOM, the safest of the two.
        write_utf16_le_bom(&tmp, &rendered)?;
        run(REG, &["import", &tmp.to_string_lossy()])
            .map_err(|e| format!("reg import {}: {e}", tmp.display()))?;
        let _ = fs::remove_file(&tmp);
        Ok(())
    }
}

impl Drop for HiveMount {
    fn drop(&mut self) {
        if !self.loaded {
            return;
        }
        self.loaded = false;
        // An open handle elsewhere makes unload fail with 5 or 1418; retry a few times.
        for attempt in 0..5 {
            match run(REG, &["unload", self.mount_point.as_str()]) {
                Ok(_) => return,
                Err(e) if attempt < 4 => {
                    std::thread::sleep(std::time::Duration::from_millis(400 * (attempt as u64 + 1)));
                    let _ = e;
                }
                Err(e) => {
                    eprintln!(
                        "warning: could not unload {} (hive {}) - run: reg unload {}   ({})",
                        self.mount_point,
                        self.file.display(),
                        self.mount_point,
                        e
                    );
                }
            }
        }
    }
}

/// reg.exe reads a bare number as decimal, but plan files use the .reg convention where
/// an unquoted value is hexadecimal, so the argument has to be normalised before it is
/// handed over. Without this, 00000010 means sixteen in the plan and ten on the command line.
fn normalize_number(reg_type: &str, data: &str) -> String {
    let t = reg_type.to_ascii_uppercase();
    if t != "REG_DWORD" && t != "REG_QWORD" {
        return data.to_string();
    }
    let d: String = data.trim().chars().filter(|c| *c != '_').collect();
    if d.is_empty() || d.starts_with("0x") || d.starts_with("0X") {
        return d;
    }
    if d.chars().all(|c| c.is_ascii_hexdigit()) {
        return format!("0x{d}");
    }
    d
}

/// Direct children of a queried key, from the text `reg query` printed.
///
/// The queried path is stripped rather than the mount point: a child of a nested key comes back as
/// `<full>\<child>`, and the mount-point prefix alone leaves the intermediate components attached, which
/// is how the original implementation lost every ControlSet under `CurrentControlSet\Services`.
fn parse_children(full: &str, alt: &str, out: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in out.lines() {
        let t = line.trim_start();
        let child = if let Some(c) = t.strip_prefix(&format!("{}\\", full)) {
            c
        } else if let Some(c) = t.strip_prefix(&format!("{}\\", alt)) {
            c
        } else {
            continue;
        };
        if !child.is_empty() && !child.contains('\\') {
            names.push(child.to_string());
        }
    }
    names
}

/// "ControlSet001" and friends: 10 fixed characters plus three digits.
fn is_control_set(name: &str) -> bool {
    name.len() == 13 && name.starts_with("ControlSet") && name[10..].bytes().all(|b| b.is_ascii_digit())
}

/// Case-insensitive path-prefix strip that only matches a whole component, so a
/// key genuinely named "@CSBackup" is left alone.
fn strip_prefix_ci<'a>(hay: &'a str, needle: &str) -> Option<&'a str> {
    if hay.len() < needle.len() || !hay[..needle.len()].eq_ignore_ascii_case(needle) {
        return None;
    }
    let rest = &hay[needle.len()..];
    if rest.is_empty() {
        return Some(rest);
    }
    if rest.starts_with('\\') {
        return Some(rest);
    }
    None
}

fn write_utf16_le_bom(path: &Path, text: &str) -> Result<(), String> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len() * 2 + 2);
    out.extend_from_slice(&[0xff, 0xfe]);
    for u in text.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(path, out).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_numbers_in_a_plan_stay_hexadecimal_when_reg_add_sees_them() {
        // reg.exe reads "00000010" as ten; the plan and .reg convention is hexadecimal.
        assert_eq!(normalize_number("REG_DWORD", "00000010"), "0x00000010");
        assert_eq!(normalize_number("reg_dword", "2"), "0x2");
        assert_eq!(normalize_number("REG_DWORD", "0x10"), "0x10");
        assert_eq!(normalize_number("REG_DWORD", "1_0000_0000"), "0x100000000");
        assert_eq!(normalize_number("REG_QWORD", "ff"), "0xff");
        // A string value must not be touched, and a decimal word is left as the writer wrote it.
        assert_eq!(normalize_number("REG_SZ", "00000010"), "00000010");
        assert_eq!(normalize_number("REG_DWORD", "start"), "start");
        assert_eq!(normalize_number("REG_DWORD", ""), "");
    }

    #[test]
    fn a_placeholder_only_matches_a_whole_path_component() {
        assert_eq!(strip_prefix_ci(r"@CS\Services", "@CS"), Some(r"\Services"));
        assert_eq!(strip_prefix_ci("@CS", "@cs"), Some(""));
        assert_eq!(strip_prefix_ci(r"CurrentControlSet001\Control", "CurrentControlSet"), None);
        assert_eq!(strip_prefix_ci(r"currentcontrolset\Control", "CurrentControlSet"), Some(r"\Control"));
        assert_eq!(strip_prefix_ci("Services", "@CS"), None);
    }

    #[test]
    fn control_set_names_are_exactly_ten_letters_and_three_digits() {
        for name in ["ControlSet001", "ControlSet002", "ControlSet999"] {
            assert!(is_control_set(name), "{name}");
        }
        // CurrentControlSet is a plain key offline, and a name with a suffix is somebody's backup.
        for name in ["CurrentControlSet", "ControlSet01", "ControlSet0011", "ControlSet00A",
                     "ControlSet", "ControlSets001", ""] {
            assert!(!is_control_set(name), "accepted {name:?}");
        }
    }

    #[test]
    fn children_of_a_nested_query_survive_the_prefix_strip() {
        // Regression: the first version stripped the mount point, so a query for
        // <mount>\CurrentControlSet\Services answered children as
        // "CurrentControlSet\Services\DiagTrack" - it contained a backslash and was dropped, which read
        // as "this hive has no ControlSet" and skipped every service row.
        let full = r"HKLM\WINJECT_4242_0\CurrentControlSet\Services";
        let alt = r"HKEY_LOCAL_MACHINE\WINJECT_4242_0\CurrentControlSet\Services";
        let out = format!(
            "\r\n{alt}\r\n\r\n    {alt}\\DiagTrack\r\n    {alt}\\HpcVoluntary\r\n\
             \r\n    {alt}\\DiagTrack\\Parameters\r\n\r\nHKEY_LOCAL_MACHINE\\WINJECT_4242_0\\WinLogon\r\n");
        assert_eq!(parse_children(full, alt, &out), vec!["DiagTrack".to_string(), "HpcVoluntary".to_string()]);
        // Same query answered under the HKLM spelling, and an unrelated key's line ignored.
        assert_eq!(parse_children(full, alt, &format!("{full}\n{full}\\AppID\n")), vec!["AppID".to_string()]);
        assert_eq!(parse_children(full, alt, "no children at all\n"), Vec::<String>::new());
    }

    #[test]
    fn a_hive_name_maps_inside_the_image_or_says_why_not() {
        let root = Path::new("F:/no-such-image");
        let err = hive_file(root, "NTUSER").unwrap_err();
        assert!(err.contains("unknown hive"), "{err}");
        assert!(err.contains("USER:<path>"), "{err}");
        // Mapping is checked before existence, so the message shows where it looked.
        for (name, tail) in [
            ("SYSTEM", r"Windows\System32\config\SYSTEM"),
            ("software", r"Windows\System32\config\SOFTWARE"),
            ("Default", r"Windows\System32\config\DEFAULT"),
            ("SAM", r"Windows\System32\config\SAM"),
            ("components", r"Windows\System32\config\COMPONENTS"),
            ("BCD", r"boot\BCD"),
        ] {
            let e = hive_file(root, name).unwrap_err();
            assert!(e.ends_with(tail) || e.contains(tail), "{name} -> {e}");
        }
        let e = hive_file(root, "USER:Documents\\NTUSER.DAT").unwrap_err();
        assert!(e.contains(r"Documents\NTUSER.DAT"), "{e}");
    }

    #[test]
    fn only_the_hive_label_is_case_insensitive() {
        let root = Path::new("F:/no-such-image");
        // A plan author writes a profile path the way Explorer shows it; uppercasing it would be a lie in
        // the report even though NTFS would still resolve it.
        let e = hive_file(root, r"user:documents\ntuser.dat").unwrap_err();
        assert!(e.contains(r"documents\ntuser.dat"), "{e}");
        assert!(hive_file(root, " SYSTEM ").unwrap_err().contains(r"config\SYSTEM"), "label not trimmed");
        assert!(hive_file(root, "USER:").unwrap_err().contains("needs a path"));
        // A profile hive still cannot climb out of the image.
        let e = hive_file(root, r"USER:..\..\Windows\System32\config\SYSTEM").unwrap_err();
        assert!(e.contains("'..' is not allowed"), "{e}");
    }
}
