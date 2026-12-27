use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// Place one file: image-relative destination, source, expected SHA-256 (lowercase hex) or empty.
    File { dst: String, src: PathBuf, sha: String },
    /// Copy a directory tree into the image.
    Tree { dst: String, src: PathBuf },
    /// Set a registry value inside an offline hive.
    Key {
        hive: String,
        path: String,
        name: String,
        kind: RegKind,
        data: String,
    },
    /// Delete a registry value (empty name deletes the value with the default name).
    DelKey { hive: String, path: String, name: String },
    /// Shortcut for SYSTEM\CurrentControlSet\Services\<name> Start value.
    Service { name: String, start: ServiceStart },
    /// Import a .reg file after substituting %%HIVE%% with the temporary mount point.
    RegFile { hive: String, src: PathBuf },
    /// Remove a path from the image.
    Remove { path: String },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RegKind {
    Dword,
    Sz,
    ExpandSz,
    MultiSz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStart {
    Auto,
    Demand,
    Disabled,
}

impl ServiceStart {
    pub fn value(self) -> &'static str {
        match self {
            ServiceStart::Auto => "2",
            ServiceStart::Demand => "3",
            ServiceStart::Disabled => "4",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" | "2" => Some(ServiceStart::Auto),
            "demand" | "manual" | "3" => Some(ServiceStart::Demand),
            "disabled" | "4" => Some(ServiceStart::Disabled),
            _ => None,
        }
    }
}

impl RegKind {
    pub fn parse(s: &str) -> Option<Self> {
        // Plans are written by hand next to .reg files, so accept both `REG_EXPAND_SZ` and `expand`:
        // dropping a leading `reg_` and the underscores leaves one spelling per kind. Without the
        // underscore pass, `REG_EXPAND_SZ` became `expand_sz` and was rejected as unknown.
        let lowered = s.to_ascii_lowercase();
        let key = lowered.strip_prefix("reg_").unwrap_or(&lowered).replace('_', "");
        match key.as_str() {
            "dword" => Some(RegKind::Dword),
            "sz" => Some(RegKind::Sz),
            "expand" | "expandsz" => Some(RegKind::ExpandSz),
            "multi" | "multisz" => Some(RegKind::MultiSz),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct Plan {
    pub source: PathBuf,
    pub entries: Vec<Entry>,
}

#[derive(Debug)]
pub struct PlanError {
    pub line: usize,
    pub message: String,
}

/// Plan format: tab-separated fields, `#` starts a comment line.
///
///   file   <dst>      <src>       <sha256|->
///   tree   <dst>      <src>
///   key    <hive>     <subkey>    <value>  <type>  <data>
///   delkey <hive>     <subkey>    <value>
///   service <name>    <auto|demand|disabled>
///   regfile <hive>    <src>
///   remove <path>
///
/// Relative source paths resolve against the directory holding the plan file.
pub fn load(path: &Path) -> Result<Plan, Vec<PlanError>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return Err(vec![PlanError { line: 0, message: format!("cannot read plan: {e}") }]),
    };
    let base_dir = path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    match parse_lines(&base_dir, &text) {
        Ok(entries) => Ok(Plan { source: path.to_path_buf(), entries }),
        Err(errors) => Err(errors),
    }
}

/// The parser, with the plan file's directory standing in for where relative sources live.
fn parse_lines(base_dir: &Path, text: &str) -> Result<Vec<Entry>, Vec<PlanError>> {
    let mut entries = Vec::new();
    let mut errors = Vec::new();

    for (no, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').map(|s| s.trim()).collect();
        let mut bad = |m: String| errors.push(PlanError { line: no + 1, message: m });
        match f[0].to_ascii_lowercase().as_str() {
            "file" if f.len() == 4 => {
                let sha = if f[3] == "-" { String::new() } else { f[3].to_ascii_lowercase() };
                if !sha.is_empty() && !sha.chars().all(|c| c.is_ascii_hexdigit()) {
                    bad(format!("sha256 field is not hex: {sha}"));
                    continue;
                }
                entries.push(Entry::File {
                    dst: f[1].to_string(),
                    src: resolve(&base_dir, f[2]),
                    sha,
                });
            }
            "tree" if f.len() == 3 => entries.push(Entry::Tree {
                dst: f[1].to_string(),
                src: resolve(&base_dir, f[2]),
            }),
            "key" if f.len() == 6 => {
                let Some(kind) = RegKind::parse(f[4]) else {
                    bad(format!("unknown registry type {}", f[4]));
                    continue;
                };
                entries.push(Entry::Key {
                    hive: f[1].to_string(),
                    path: f[2].to_string(),
                    name: f[3].to_string(),
                    kind,
                    data: f[5].to_string(),
                });
            }
            "delkey" if f.len() == 4 => entries.push(Entry::DelKey {
                hive: f[1].to_string(),
                path: f[2].to_string(),
                name: f[3].to_string(),
            }),
            "service" if f.len() == 3 => {
                let Some(start) = ServiceStart::parse(f[2]) else {
                    bad(format!("unknown start type {}", f[2]));
                    continue;
                };
                entries.push(Entry::Service { name: f[1].to_string(), start });
            }
            "regfile" if f.len() == 3 => entries.push(Entry::RegFile {
                hive: f[1].to_string(),
                src: resolve(&base_dir, f[2]),
            }),
            "remove" if f.len() == 2 => entries.push(Entry::Remove { path: f[1].to_string() }),
            other => bad(format!("unrecognized entry \"{}\" (expected file/tree/key/delkey/service/regfile/remove)", other)),
        }
    }

    if errors.is_empty() {
        Ok(entries)
    } else {
        Err(errors)
    }
}

fn resolve(base: &Path, p: &str) -> PathBuf {
    let cand = Path::new(p);
    if cand.is_absolute() || p.contains("://") {
        cand.to_path_buf()
    } else {
        base.join(cand)
    }
}

/// Rejects anything that could escape the mounted image root.
pub fn join_checked(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel = rel.trim().replace('/', "\\");
    if rel.is_empty() {
        return Err("empty destination path".into());
    }
    if Path::new(&rel).is_absolute() || rel.starts_with("\\\\") {
        return Err(format!("destination must be image-relative, got: {rel}"));
    }
    let mut norm = PathBuf::new();
    for part in rel.split('\\') {
        match part {
            "" | "." => continue,
            ".." => {
                return Err(format!("'..' is not allowed in an image-relative path: {rel}"));
            }
            p => norm.push(p),
        }
    }
    Ok(root.join(norm))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Vec<Entry> {
        parse_lines(Path::new("plans"), text)
            .unwrap_or_else(|e| panic!("rejected: {:?}", e.iter().map(|x| &x.message).collect::<Vec<_>>()))
    }

    #[test]
    fn join_checked_keeps_every_write_inside_the_image() {
        let root = Path::new("F:/image");
        assert_eq!(
            join_checked(root, r"Windows\System32\drivers\x.sys").unwrap(),
            root.join(r"Windows\System32\drivers\x.sys")
        );
        assert_eq!(join_checked(root, "Windows//System32/./a.dll").unwrap(),
                   root.join(r"Windows\System32\a.dll"));
        assert_eq!(join_checked(root, r"\Windows\a.dll").unwrap(), root.join(r"Windows\a.dll"));
        for bad in ["", "   ", r"C:\Windows\a.dll", r"\\nas\share\a.dll", "..", r"a\..\b", r"..\a"] {
            assert!(join_checked(root, bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn service_start_accepts_the_aliases_and_numbers_a_plan_writer_reaches_for() {
        let cases = [
            ("auto", ServiceStart::Auto), ("AUTO", ServiceStart::Auto), ("2", ServiceStart::Auto),
            ("demand", ServiceStart::Demand), ("manual", ServiceStart::Demand),
            ("3", ServiceStart::Demand), ("disabled", ServiceStart::Disabled),
            ("DISABLED", ServiceStart::Disabled), ("4", ServiceStart::Disabled),
        ];
        for (text, want) in cases {
            assert_eq!(ServiceStart::parse(text), Some(want), "{text}");
        }
        for text in ["boot", "system", "", "0", "5", "automatic"] {
            assert_eq!(ServiceStart::parse(text), None, "accepted {text:?}");
        }
        assert_eq!(ServiceStart::Auto.value(), "2");
        assert_eq!(ServiceStart::Disabled.value(), "4");
    }

    #[test]
    fn registry_types_work_in_both_plan_and_reg_file_spelling() {
        let cases = [
            ("dword", RegKind::Dword), ("REG_DWORD", RegKind::Dword),
            ("sz", RegKind::Sz), ("REG_SZ", RegKind::Sz),
            ("expand", RegKind::ExpandSz), ("REG_EXPAND_SZ", RegKind::ExpandSz),
            ("expandsz", RegKind::ExpandSz),
            ("multi", RegKind::MultiSz), ("REG_MULTI_SZ", RegKind::MultiSz),
            ("multisz", RegKind::MultiSz),
            ("SZ", RegKind::Sz), ("EXPAND_SZ", RegKind::ExpandSz), ("DWORD", RegKind::Dword),
            ("MULTI_SZ", RegKind::MultiSz),
        ];
        for (text, want) in cases {
            assert_eq!(RegKind::parse(text), Some(want), "{text}");
        }
        for text in ["binary", "qword", "", "reg_", "none", " Reg_SZ"] {
            assert_eq!(RegKind::parse(text), None, "accepted {text:?}");
        }
    }

    #[test]
    fn a_row_is_fields_not_whitespace() {
        // Destination paths and value names may contain spaces; a tab is the only separator.
        let entries = parse("key\tSYSTEM\t@CS\\Services\ta service\tREG_SZ\tsome value\n");
        match &entries[0] {
            Entry::Key { hive, path, name, kind, data } => {
                assert_eq!((hive.as_str(), path.as_str()), ("SYSTEM", r"@CS\Services"));
                assert_eq!(name, "a service");
                assert_eq!(*kind, RegKind::Sz);
                assert_eq!(data, "some value");
            }
            other => panic!("wrong entry {other:?}"),
        }
    }

    #[test]
    fn comments_and_blank_lines_are_not_entries() {
        let entries = parse("# a comment\n\n   \nservice\tAppID\tmanual\n\t# indented comment\n");
        assert_eq!(entries.len(), 1);
        // A line whose first field is empty after trimming never reaches a verb.
        assert!(matches!(parse("remove\t\\Windows\\Temp")[0], Entry::Remove { .. }));
    }

    #[test]
    fn relative_sources_resolve_against_the_plan_directory() {
        let entries = parse("file\tWindows\\A.dll\tbin/a.dll\t-\n");
        match &entries[0] {
            Entry::File { src, sha, dst, .. } => {
                assert_eq!(src, &Path::new("plans").join("bin").join("a.dll"));
                assert_eq!(sha, "");
                assert_eq!(dst, r"Windows\A.dll");
            }
            other => panic!("wrong entry {other:?}"),
        }
        let abs = parse("file\tWindows\\A.dll\tF:/s2c/out/A.dll\tead1ead2\n");
        match &abs[0] {
            Entry::File { src, sha, .. } => {
                assert!(src.is_absolute(), "{}", src.display());
                assert_eq!(sha, "ead1ead2");
            }
            other => panic!("wrong entry {other:?}"),
        }
    }

    #[test]
    fn a_bad_plan_is_rejected_with_the_line_number_a_writer_can_use() {
        let errs = parse_lines(Path::new("."), "file\tonly\ttwo\n").unwrap_err();
        assert_eq!(errs[0].line, 1);
        assert!(errs[0].message.contains("file"), "{}", errs[0].message);

        let errs = parse_lines(Path::new("."), "\n\nkey\tSYSTEM\tk\tv\tnotatype\t1\n").unwrap_err();
        assert_eq!(errs[0].line, 3);
        assert!(errs[0].message.contains("notatype"), "{}", errs[0].message);

        let errs = parse_lines(Path::new("."), "service\tx\tsometimes\n").unwrap_err();
        assert!(errs[0].message.contains("sometimes"), "{}", errs[0].message);

        // A sha256 field that is not hex would silently disable the integrity check it is there for.
        let errs = parse_lines(Path::new("."), "file\ta\tb\tnot-hex-please\n").unwrap_err();
        assert!(errs[0].message.contains("not hex"), "{}", errs[0].message);
        assert_eq!(parse_lines(Path::new("."), "file\ta\tb\t-\n").unwrap().len(), 1);
        match &parse_lines(Path::new("."), "file\ta\tb\tDEADBEEF\n").unwrap()[0] {
            Entry::File { sha, .. } => assert_eq!(sha, "deadbeef"),
            other => panic!("wrong entry {other:?}"),
        }
    }

    #[test]
    fn every_verb_the_help_lists_is_a_verb_the_parser_knows() {
        for line in HELP_VERBS {
            assert!(parse_lines(Path::new("."), line).is_ok(), "help advertises: {line}");
        }
    }

    const HELP_VERBS: [&str; 7] = [
        "file\td\ts\t-",
        "tree\td\ts",
        "key\th\tp\tv\tdword\t1",
        "delkey\th\tp\tv",
        "service\ts\tauto",
        "regfile\th\ts.reg",
        "remove\tp",
    ];
}
