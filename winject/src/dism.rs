use std::path::Path;

use crate::util::run;

const DISM: &str = "dism.exe";

#[derive(Debug, Clone)]
pub struct WimEntry {
    pub index: u32,
    pub name: String,
    pub description: String,
    pub size_bytes: u64,
}

fn field(line: &str, key: &str) -> Option<String> {
    let (label, rest) = line.split_once(':')?;
    if !label.trim().eq_ignore_ascii_case(key) {
        return None;
    }
    let rest = rest.trim();
    if key.eq_ignore_ascii_case("size") {
        // "17,365,123,456 bytes"
        let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
        return Some(digits);
    }
    Some(rest.to_string())
}

pub fn get_wim_info(image: &Path) -> Result<Vec<WimEntry>, String> {
    let wf = format!("/WimFile:{}", win_path(image));
    let out = run(DISM, &["/English", "/Get-WimInfo", wf.as_str()])?;
    let mut entries = Vec::new();
    let mut cur: Option<WimEntry> = None;
    for line in out.lines() {
        let l = line.trim_start();
        if let Some(v) = field(l, "index") {
            if let Some(prev) = cur.take() {
                entries.push(prev);
            }
            if let Ok(index) = v.trim().parse::<u32>() {
                cur = Some(WimEntry {
                    index,
                    name: String::new(),
                    description: String::new(),
                    size_bytes: 0,
                });
            }
        } else if cur.is_some() {
            let e = cur.as_mut().unwrap();
            if let Some(v) = field(l, "name") {
                if e.name.is_empty() {
                    e.name = v;
                }
            } else if let Some(v) = field(l, "description") {
                if !e.description.is_empty() || v != e.name {
                    e.description = v;
                }
            } else if let Some(v) = field(l, "size") {
                e.size_bytes = v.parse().unwrap_or(0);
            }
        }
    }
    if let Some(prev) = cur {
        entries.push(prev);
    }
    if entries.is_empty() {
        return Err("DISM returned no image indexes".into());
    }
    Ok(entries)
}

pub fn apply(image: &Path, index: u32, target: &Path, verify: bool) -> Result<String, String> {
    let wi = format!("/ImageFile:{}", win_path(image));
    let ii = format!("/Index:{index}");
    let it = format!("/ApplyDir:{}", win_path(target));
    let mut args = vec!["/English", "/Apply-Image", wi.as_str(), ii.as_str(), it.as_str()];
    if verify {
        args.push("/Verify");
    }
    run(DISM, &args)
}

pub fn capture(root: &Path, out_image: &Path, name: &str, compress: &str) -> Result<String, String> {
    let is = format!("/Capture-Image");
    let path = format!("/ImageFile:{}", win_path(out_image));
    let src = format!("/CaptureDir:{}", win_path(root));
    let nm = format!("/Name:{name}");
    let cm = format!("/Compress:{compress}");
    run(DISM, &["/English", is.as_str(), path.as_str(), src.as_str(), nm.as_str(), cm.as_str()])
}

pub fn export(
    src_image: &Path,
    src_index: u32,
    dst_image: &Path,
    compress: &str,
    bootable: bool,
) -> Result<String, String> {
    let si = format!("/SourceImageFile:{}", win_path(src_image));
    let ii = format!("/SourceIndex:{src_index}");
    let di = format!("/DestinationImageFile:{}", win_path(dst_image));
    let cm = format!("/Compress:{compress}");
    let bt = "/Bootable";
    let mut args = vec!["/English", "/Export-Image", si.as_str(), ii.as_str(), di.as_str(), cm.as_str()];
    if bootable {
        args.push(bt);
    }
    run(DISM, &args)
}

pub fn win_path(p: &Path) -> String {
    p.to_string_lossy().replace('/', "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dism_column_is_found_whatever_the_console_language_labels_it_with() {
        let line = "    Description : Windows 10 IoT Enterprise LTSC 2021";
        assert_eq!(field(line, "description").as_deref(), Some("Windows 10 IoT Enterprise LTSC 2021"));
        assert_eq!(field(line, "NAME"), None);
        // A value may itself contain the separator.
        assert_eq!(field("Name : Lenovo: custom", "name").as_deref(), Some("Lenovo: custom"));
        assert_eq!(field("no colon at all", "size"), None);
        assert_eq!(field("", "size"), None);
    }

    #[test]
    fn a_size_is_digits_even_when_the_local_format_groups_them() {
        assert_eq!(field("Size : 17,365,123,456 bytes", "size").as_deref(), Some("17365123456"));
        assert_eq!(field("Size : 4.294.967.296 bytes", "size").as_deref(), Some("4294967296"));
        assert_eq!(field("Size : 512 bytes", "size").as_deref(), Some("512"));
    }

    #[test]
    fn paths_handed_to_dism_use_backslashes() {
        assert_eq!(win_path(Path::new("F:/s2c/out/A.dll")), r"F:\s2c\out\A.dll");
        assert_eq!(win_path(Path::new(r"F:\s2c\out")), r"F:\s2c\out");
    }
}
