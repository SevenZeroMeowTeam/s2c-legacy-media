mod dism;
mod hive;
mod plan;
mod scrub;
mod sha256;
mod unattend;
mod util;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use plan::{Entry, RegKind};
use util::{copy_with_backup, ensure_dir, human_bytes, json_escape, now_stamp, run, sha256_file};

const HELP: &str = r#"winject - offline Windows image customizer (DISM + offline registry)

usage: winject <command> [options]

  probe    <image.wim|esd>            list image indexes (name, edition, size)
  apply    <image> --index N --target DIR [--no-verify]
                                      apply one index to a directory (/Verify by default)
  inject   --root DIR --plan PLAN     place files and patch offline hives from a plan
             [--dry-run] [--report FILE]
  verify   --root DIR --plan PLAN     re-hash every injected file against the plan
  unattend --out DIR [--lang zh-CN] [--tz "China Standard Time"] [--index 1]
             [--autologon USER] [--password PASS] [--protect 1|2|3]
                                      generate autounattend.xml + unattend.xml + notes
  capture  --root DIR --out WIM [--name N] [--compress max|fast|none]
  export   --in WIM --out ESD [--index 1] [--compress recovery] [--bootable]
  scrub    --root DIR [--apply] [--find TOKEN]
                                      find (then optionally delete) build-machine artefacts
  hash     FILE...                    SHA-256 of files
  doctor                              report what this machine can and cannot do
  selftest                            check the built-in SHA-256 and the path guard, then exit

Plan file: tab separated, '#' starts a comment.
  file    <dst-in-image>  <src>            <sha256|->
  tree    <dst-in-image>  <src-dir>
  key     <HIVE>          <subkey>         <value> <type> <data>
                                      @CS\ and CurrentControlSet\ expand to every
                                      ControlSetNNN; a bare dword value is hexadecimal
  delkey  <HIVE>          <subkey>         <value>
  service <name>          auto|demand|disabled
  regfile <HIVE>          <file.reg>       (%%HIVE%% is replaced by the mount point)
  remove  <path-in-image>
"#;

struct Args {
    positional: Vec<String>,
    flags: BTreeMap<String, String>,
    bools: Vec<String>,
}

impl Args {
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(|s| s.as_str())
    }
    fn has(&self, k: &str) -> bool {
        self.bools.iter().any(|f| f == k)
    }
    fn need(&self, k: &str, cmd: &str) -> Result<PathBuf, String> {
        self.get(k)
            .map(PathBuf::from)
            .ok_or_else(|| format!("{cmd}: --{k} is required"))
    }
}

/// Flags that take no value. Anything else grabs the token after it, which used to happen to these too:
/// `hash --dry-run F:\a.dll` lost the file into a flag named dry-run and reported a hash of nothing.
const BOOL_FLAGS: &[&str] = &["dry-run", "no-verify", "bootable", "apply"];

fn parse_args(argv: &[String]) -> Args {
    let mut a = Args { positional: Vec::new(), flags: BTreeMap::new(), bools: Vec::new() };
    let mut i = 0;
    while i < argv.len() {
        let t = &argv[i];
        if let Some(rest) = t.strip_prefix("--") {
            if let Some((k, v)) = rest.split_once('=') {
                a.flags.insert(k.to_string(), v.to_string());
            } else if BOOL_FLAGS.contains(&rest) {
                a.bools.push(rest.to_string());
            } else if i + 1 < argv.len() && !argv[i + 1].starts_with("--") {
                a.flags.insert(rest.to_string(), argv[i + 1].clone());
                i += 1;
            } else {
                a.bools.push(rest.to_string());
            }
        } else {
            a.positional.push(t.clone());
        }
        i += 1;
    }
    a
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match argv.first() {
        Some(c) if c != "-h" && c != "--help" && c != "help" => c.clone(),
        _ => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
    };
    let args = parse_args(&argv[1..]);
    match dispatch(&cmd, &args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cmd: &str, args: &Args) -> Result<(), String> {
    match cmd {
        "probe" => cmd_probe(args),
        "apply" => cmd_apply(args),
        "inject" => cmd_inject(args),
        "verify" => cmd_verify(args),
        "unattend" => cmd_unattend(args),
        "capture" => cmd_capture(args),
        "export" => cmd_export(args),
        "scrub" => cmd_scrub(args),
        "hash" => cmd_hash(args),
        "doctor" => cmd_doctor(),
        "selftest" => cmd_selftest(),
        other => Err(format!("unknown command \"{other}\" (try: winject --help)")),
    }
}

fn cmd_probe(args: &Args) -> Result<(), String> {
    let image = match args.positional.first() {
        Some(p) => PathBuf::from(p),
        None => return Err("probe: an image path is required".into()),
    };
    if !image.exists() {
        return Err(format!("no such file: {}", image.display()));
    }
    let entries = dism::get_wim_info(&image)?;
    println!("{}", image.display());
    for e in &entries {
        println!(
            "  index {} : {} | {} | {}",
            e.index,
            if e.name.is_empty() { "?" } else { &e.name },
            if e.description.is_empty() { "-" } else { &e.description },
            human_bytes(e.size_bytes)
        );
    }
    Ok(())
}

fn cmd_apply(args: &Args) -> Result<(), String> {
    let image = match args.positional.first() {
        Some(p) => PathBuf::from(p),
        None => return Err("apply: an image path is required".into()),
    };
    let index: u32 = args
        .get("index")
        .ok_or("apply: --index is required (run `probe` first)")?
        .parse()
        .map_err(|_| "apply: --index must be a number")?;
    let target = args.need("target", "apply")?;
    ensure_dir(&target)?;
    if fs::read_dir(&target).map(|mut r| r.next().is_some()).unwrap_or(false) {
        return Err(format!(
            "apply: {} is not empty. DISM would mix trees; pick an empty directory.",
            target.display()
        ));
    }
    println!("applying index {index} of {} -> {}", image.display(), target.display());
    dism::apply(&image, index, &target, !args.has("no-verify"))?;
    println!("applied.");
    let counts = count_tree(&target);
    println!("  {} paths, {}", counts.0, human_bytes(counts.1));
    Ok(())
}

fn count_tree(root: &Path) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for e in rd.flatten() {
            let p = e.path();
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => stack.push(p),
                Ok(m) => {
                    files += 1;
                    bytes += m.len();
                }
                Err(_) => {}
            }
        }
    }
    (files, bytes)
}

fn cmd_inject(args: &Args) -> Result<(), String> {
    let root = args.need("root", "inject")?;
    if !root.exists() {
        return Err(format!("inject: {} does not exist", root.display()));
    }
    let plan_path = args.need("plan", "inject")?;
    let plan = plan::load(&plan_path).map_err(|errs| {
        let mut s = format!("plan has {} problem(s):", errs.len());
        for e in errs {
            s.push_str(&format!("\n  line {}: {}", e.line, e.message));
        }
        s
    })?;
    let dry = args.has("dry-run");
    let backup_root = root.join("winject-backup");
    let scratch = root.join("winject-scratch");
    let mut rows: Vec<String> = Vec::new();
    let mut failures = 0usize;
    let mut hives_used: Vec<String> = Vec::new();

    // One mount per hive, reused across entries, unloaded in reverse order at scope end.
    let hive_order: Vec<String> = plan
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Key { hive, .. } | Entry::DelKey { hive, .. } | Entry::RegFile { hive, .. } => {
                Some(hive.clone())
            }
            Entry::Service { .. } => Some("SYSTEM".to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .into_iter()
        .fold(Vec::new(), |mut acc, h| {
            if !acc.contains(&h) {
                acc.push(h);
            }
            acc
        });

    if !dry {
        ensure_dir(&backup_root)?;
        ensure_dir(&scratch)?;
    }

    let mut mounted: Vec<(String, hive::HiveMount)> = Vec::new();
    for h in &hive_order {
        if dry {
            hives_used.push(h.clone());
            continue;
        }
        match hive::HiveMount::open(&root, h) {
            Ok(m) => {
                hives_used.push(h.clone());
                mounted.push((h.clone(), m));
            }
            Err(e) => {
                failures += 1;
                rows.push(row("hive", h, "failed", &e));
            }
        }
    }
    let mount_for = |name: &str| -> Result<&hive::HiveMount, String> {
        mounted
            .iter()
            .find(|(h, _)| h.eq_ignore_ascii_case(name))
            .map(|(_, m)| m)
            .ok_or_else(|| format!("hive {name} could not be mounted"))
    };

    for entry in &plan.entries {
        match entry {
            Entry::File { dst, src, sha } => {
                let target = match plan::join_checked(&root, dst) {
                    Ok(t) => t,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("file", dst, "rejected", &e));
                        continue;
                    }
                };
                if !src.exists() {
                    failures += 1;
                    rows.push(row("file", dst, "missing-source", &src.display().to_string()));
                    continue;
                }
                let actual = match sha256_file(src) {
                    Ok(h) => h,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("file", dst, "read-error", &e.to_string()));
                        continue;
                    }
                };
                if !sha.is_empty() && &actual != sha {
                    failures += 1;
                    rows.push(row(
                        "file",
                        dst,
                        "hash-mismatch",
                        &format!("source is {actual}, plan says {sha}"),
                    ));
                    continue;
                }
                if dry {
                    rows.push(row("file", dst, "dry-run", &actual));
                    continue;
                }
                match copy_with_backup(src, &target, &backup_root, &root) {
                    Ok(bak) => {
                        let note = match bak {
                            Some(b) => format!("sha256={actual} backup={}", b.display()),
                            None => format!("sha256={actual}"),
                        };
                        rows.push(row("file", dst, "ok", &note));
                    }
                    Err(e) => {
                        failures += 1;
                        rows.push(row("file", dst, "copy-failed", &e.to_string()));
                    }
                }
            }
            Entry::Tree { dst, src } => {
                let target = match plan::join_checked(&root, dst) {
                    Ok(t) => t,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("tree", dst, "rejected", &e));
                        continue;
                    }
                };
                if !src.is_dir() {
                    failures += 1;
                    rows.push(row("tree", dst, "missing-source", &src.display().to_string()));
                    continue;
                }
                let (n, b) = count_tree(src);
                if dry {
                    rows.push(row("tree", dst, "dry-run", &format!("{n} files, {}", human_bytes(b))));
                    continue;
                }
                match copy_tree(src, &target) {
                    Ok(copied) => rows.push(row("tree", dst, "ok", &format!("{copied} files copied"))),
                    Err(e) => {
                        failures += 1;
                        rows.push(row("tree", dst, "copy-failed", &e));
                    }
                }
            }
            Entry::Key { hive: h, path, name, kind, data } => {
                let label = format!("{h}\\{path}\\{name}");
                if dry {
                    let shown = if h.eq_ignore_ascii_case("SYSTEM")
                        && (path.starts_with("@CS") || path.contains("CurrentControlSet"))
                    {
                        " for every ControlSetNNN"
                    } else {
                        ""
                    };
                    rows.push(row("key", &label, "dry-run", &format!("{:?}={data}{shown}", kind)));
                    continue;
                }
                let m = match mount_for(h) {
                    Ok(m) => m,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("key", &label, "failed", &e));
                        continue;
                    }
                };
                let (paths, note) = m.resolve_paths(h, path);
                if paths.is_empty() {
                    failures += 1;
                    rows.push(row(
                        "key",
                        &label,
                        note.unwrap_or("skipped"),
                        "SYSTEM hive has no ControlSetNNN keys to write",
                    ));
                    continue;
                }
                if note == Some("no-controlset") {
                    rows.push(row("warn", &label, "no-controlset", &format!("wrote {path} only")));
                }
                let mut errs: Vec<String> = Vec::new();
                for p in &paths {
                    if let Err(e) = m.set_value(p, name, reg_type(kind), data) {
                        errs.push(format!("{p}: {e}"));
                    }
                }
                let detail = format!("{:?}={data} in {}", kind, paths.join(","));
                push_res(&mut rows, &mut failures, "key", &label, if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) }, &detail);
            }
            Entry::DelKey { hive: h, path, name } => {
                let label = format!("{h}\\{path}\\{name}");
                if dry {
                    rows.push(row("delkey", &label, "dry-run", ""));
                    continue;
                }
                let m = match mount_for(h) {
                    Ok(m) => m,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("delkey", &label, "failed", &e));
                        continue;
                    }
                };
                let (paths, note) = m.resolve_paths(h, path);
                if paths.is_empty() {
                    failures += 1;
                    rows.push(row("delkey", &label, note.unwrap_or("skipped"), "no ControlSetNNN keys in the SYSTEM hive"));
                    continue;
                }
                let mut errs: Vec<String> = Vec::new();
                let mut all_absent = true;
                for p in &paths {
                    match m.delete_value(p, name) {
                        Ok(()) => all_absent = false,
                        Err(_) if m.value_absent(p, name) => {}
                        Err(e) => errs.push(format!("{p}: {e}")),
                    }
                }
                if errs.is_empty() && all_absent {
                    rows.push(row("delkey", &label, "absent", "nothing to delete"));
                    continue;
                }
                let detail = format!("deleted from {}", paths.join(","));
                push_res(&mut rows, &mut failures, "delkey", &label, if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) }, &detail);
            }
            Entry::Service { name, start } => {
                let label = format!("service {name}");
                if dry {
                    rows.push(row("service", &label, "dry-run", &format!("Start={}", start.value())));
                    continue;
                }
                let m = match mount_for("SYSTEM") {
                    Ok(m) => m,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("service", &label, "failed", &e));
                        continue;
                    }
                };
                // CurrentControlSet is a real key in an offline SYSTEM hive, so a
                // write through it never reaches the set Select\Current points at.
                let sets = m.control_sets();
                if sets.is_empty() {
                    rows.push(row(
                        "warn",
                        &label,
                        "no-controlset",
                        "SYSTEM hive has no ControlSet00N keys; writing CurrentControlSet only",
                    ));
                }
                let targets: Vec<String> = if sets.is_empty() {
                    vec!["CurrentControlSet".to_string()]
                } else {
                    sets
                };
                let mut errs: Vec<String> = Vec::new();
                let mut absent: Vec<String> = Vec::new();
                for cs in &targets {
                    // set_value creates the key, so a service this build does not ship would be
                    // written and reported as success.  Ask first: an LTSC image has fewer
                    // services than vNext, and a plan row that silently invents one is a lie in
                    // the report even though the write itself is harmless.
                    let parent = format!("{}\\Services", cs);
                    if !m.list_subkeys(&parent)
                        .iter()
                        .any(|k| k.eq_ignore_ascii_case(name))
                    {
                        absent.push(cs.clone());
                    }
                    let sub = format!("{}\\Services\\{name}", cs);
                    if let Err(e) = m.set_value(&sub, "Start", "REG_DWORD", start.value()) {
                        errs.push(format!("{cs}: {e}"));
                    }
                }
                if !absent.is_empty() {
                    let scope = if absent.len() == targets.len() {
                        "no such service in this image - the created key is never read"
                    } else {
                        "present in the other ControlSet only"
                    };
                    rows.push(row(
                        "warn",
                        &label,
                        "no-such-service",
                        &format!(
                            "Services\\{name} was absent in {} before the write; {}",
                            absent.join(","),
                            scope
                        ),
                    ));
                }
                let active = m
                    .read_dword("Select", "Current")
                    .map(|n| format!("ControlSet{:03}", n))
                    .unwrap_or_default();
                let detail = format!(
                    "Start={} in {}{}",
                    start.value(),
                    targets.join(","),
                    if active.is_empty() {
                        String::new()
                    } else {
                        format!(" (Select\\Current = {active})")
                    }
                );
                push_res(
                    &mut rows,
                    &mut failures,
                    "service",
                    &label,
                    if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) },
                    &detail,
                );
            }
            Entry::RegFile { hive: h, src } => {
                let label = format!("{h} <- {}", src.display());
                if dry {
                    rows.push(row("regfile", &label, "dry-run", ""));
                    continue;
                }
                let m = match mount_for(h) {
                    Ok(m) => m,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("regfile", &label, "failed", &e));
                        continue;
                    }
                };
                let res = m.import_template(src, &scratch);
                push_res(&mut rows, &mut failures, "regfile", &label, res, "imported");
            }
            Entry::Remove { path } => {
                let target = match plan::join_checked(&root, path) {
                    Ok(t) => t,
                    Err(e) => {
                        failures += 1;
                        rows.push(row("remove", path, "rejected", &e));
                        continue;
                    }
                };
                if dry {
                    rows.push(row("remove", path, "dry-run", ""));
                    continue;
                }
                let res = if target.is_dir() {
                    fs::remove_dir_all(&target).map(|_| ()).map_err(|e| e.to_string())
                } else if target.exists() {
                    fs::remove_file(&target).map(|_| ()).map_err(|e| e.to_string())
                } else {
                    Ok(())
                };
                push_res(&mut rows, &mut failures, "remove", path, res, "removed");
            }
        }
    }

    drop(mounted);
    if !dry {
        let _ = fs::remove_dir_all(&scratch);
    }

    let report = format!(
        "{{\n  \"tool\": \"winject\",\n  \"at\": \"{}\",\n  \"root\": \"{}\",\n  \"plan\": \"{}\",\n  \"mode\": \"{}\",\n  \"hives\": [{}],\n  \"failures\": {},\n  \"entries\": [\n    {}\n  ]\n}}\n",
        now_stamp(),
        json_escape(&root.display().to_string()),
        json_escape(&plan.source.display().to_string()),
        if dry { "dry-run" } else { "applied" },
        hives_used.iter().map(|h| format!("\"{}\"", json_escape(h))).collect::<Vec<_>>().join(", "),
        failures,
        rows.join(",\n    ")
    );
    let report_path = match args.get("report") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from("winject-inject-report.json"),
    };
    fs::write(&report_path, &report).map_err(|e| format!("cannot write report: {e}"))?;
    for r in &rows {
        println!("  {}", r);
    }
    println!("report: {}", report_path.display());
    if failures > 0 {
        Err(format!("{failures} plan entr(ies) failed; nothing was rolled back automatically, see the report"))
    } else if dry {
        println!("dry run complete, no changes made");
        Ok(())
    } else {
        println!("injected {} entries", plan.entries.len());
        Ok(())
    }
}

fn reg_type(k: &RegKind) -> &'static str {
    match k {
        RegKind::Dword => "REG_DWORD",
        RegKind::Sz => "REG_SZ",
        RegKind::ExpandSz => "REG_EXPAND_SZ",
        RegKind::MultiSz => "REG_MULTI_SZ",
    }
}

fn row(kind: &str, target: &str, status: &str, detail: &str) -> String {
    format!(
        "{{\"kind\":\"{}\",\"target\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}",
        json_escape(kind),
        json_escape(target),
        json_escape(status),
        json_escape(detail)
    )
}

fn push_res(
    rows: &mut Vec<String>,
    failures: &mut usize,
    kind: &str,
    label: &str,
    res: Result<(), String>,
    ok_detail: &str,
) {
    match res {
        Ok(_) => rows.push(row(kind, label, "ok", ok_detail)),
        Err(e) => {
            *failures += 1;
            rows.push(row(kind, label, "failed", &e));
        }
    }
}

fn copy_tree(src: &Path, dst: &Path) -> Result<usize, String> {
    ensure_dir(dst)?;
    let mut copied = 0usize;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((s, d)) = stack.pop() {
        let rd = fs::read_dir(&s).map_err(|e| format!("{}: {e}", s.display()))?;
        for e in rd.flatten() {
            let sp = e.path();
            let dp = d.join(e.file_name());
            let m = fs::symlink_metadata(&sp).map_err(|x| x.to_string())?;
            if m.is_dir() {
                ensure_dir(&dp)?;
                stack.push((sp, dp));
            } else if m.is_file() {
                ensure_dir(dp.parent().unwrap_or(Path::new(".")))?;
                let tmp = dp.with_extension("winject-tmp");
                fs::copy(&sp, &tmp).map_err(|x| format!("{}: {x}", sp.display()))?;
                if dp.exists() {
                    fs::remove_file(&dp).map_err(|x| x.to_string())?;
                }
                fs::rename(&tmp, &dp).map_err(|x| x.to_string())?;
                copied += 1;
            }
        }
    }
    Ok(copied)
}

fn cmd_verify(args: &Args) -> Result<(), String> {
    let root = args.need("root", "verify")?;
    let plan_path = args.need("plan", "verify")?;
    let plan = plan::load(&plan_path).map_err(|e| format!("plan: {} errors", e.len()))?;
    let mut bad = 0usize;
    let mut checked = 0usize;
    for entry in &plan.entries {
        if let Entry::File { dst, sha, .. } = entry {
            let target = plan::join_checked(&root, dst)?;
            if !target.exists() {
                println!("  MISSING  {dst}");
                bad += 1;
                continue;
            }
            let actual = sha256_file(&target).map_err(|e| format!("{dst}: {e}"))?;
            checked += 1;
            if sha.is_empty() || &actual == sha {
                println!("  OK       {dst}  {}", &actual[..16]);
            } else {
                println!("  DIFFER   {dst}\n             actual   {actual}\n             expected {sha}");
                bad += 1;
            }
        }
    }
    if checked == 0 {
        println!("plan has no file entries to verify");
    }
    if bad > 0 {
        Err(format!("{bad} of {} file entries are not as planned", checked + bad))
    } else {
        println!("{checked} file entries verified");
        Ok(())
    }
}

fn cmd_unattend(args: &Args) -> Result<(), String> {
    let out = args.need("out", "unattend")?;
    let mut o = unattend::Options::default();
    if let Some(v) = args.get("lang") {
        o.language = v.to_string();
        o.user_locale = v.to_string();
    }
    if let Some(v) = args.get("tz") {
        o.timezone = v.to_string();
    }
    if let Some(v) = args.get("index") {
        o.image_index = v.parse().map_err(|_| "unattend: --index must be a number")?;
    }
    if let Some(v) = args.get("protect") {
        o.protect_your_pc = Some(v.parse().map_err(|_| "unattend: --protect must be 1, 2 or 3")?);
    }
    if let Some(user) = args.get("autologon") {
        o.auto_logon = Some(unattend::AutoLogon {
            user: user.to_string(),
            password: args.get("password").map(|s| s.to_string()),
            count: 1,
        });
    }
    let (n, warnings) = unattend::write_pair(&out, &o).map_err(|e| e.to_string())?;
    println!("wrote {} answer files to {}", n, out.display());
    for w in &warnings {
        eprintln!("warning: {w}");
    }
    Ok(())
}

fn cmd_capture(args: &Args) -> Result<(), String> {
    let root = args.need("root", "capture")?;
    let out = args.need("out", "capture")?;
    let name = args.get("name").unwrap_or("winject image");
    let compress = args.get("compress").unwrap_or("max");
    println!("capturing {} -> {} (compress {compress})", root.display(), out.display());
    dism::capture(&root, &out, name, compress)?;
    let size = fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    println!("captured: {}", human_bytes(size));
    Ok(())
}

fn cmd_export(args: &Args) -> Result<(), String> {
    let src = args.need("in", "export")?;
    let dst = args.need("out", "export")?;
    let index: u32 = args.get("index").unwrap_or("1").parse().map_err(|_| "export: --index must be a number")?;
    let compress = args.get("compress").unwrap_or("recovery");
    println!("exporting index {index} of {} -> {} (compress {compress})", src.display(), dst.display());
    dism::export(&src, index, &dst, compress, args.has("bootable"))?;
    let before = fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
    let after = fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
    println!("{} -> {}", human_bytes(before), human_bytes(after));
    if compress == "recovery" {
        println!("note: DISM writes non-solid LZMS. A solid install.esd like the reference image needs wimlib-imagex --solid.");
    }
    Ok(())
}

fn cmd_scrub(args: &Args) -> Result<(), String> {
    let root = args.need("root", "scrub")?;
    let findings = scrub::scan(&root);
    println!("{}", scrub::summary(&findings));
    for f in &findings {
        println!("  {} {}", if f.is_dir { "dir " } else { "file" }, f.path.display());
    }
    if let Some(token) = args.get("find") {
        let dirs = ["Windows\\Panther", "Windows\\System32\\Sysprep", "Windows\\INF"];
        let hits = scrub::find_token(&root, &dirs, token, 32 * 1024 * 1024);
        println!("token \"{token}\": {} hit(s)", hits.len());
        for h in hits.iter().take(40) {
            println!("  {}", h.display());
        }
    }
    if args.has("apply") {
        let (n, bytes, errors) = scrub::apply_removals(&findings);
        println!("removed {n} artefacts ({})", human_bytes(bytes));
        for e in errors {
            eprintln!("  could not remove {e}");
        }
    } else if !findings.is_empty() {
        println!("dry run: pass --apply to delete these");
    }
    Ok(())
}

fn cmd_hash(args: &Args) -> Result<(), String> {
    for p in &args.positional {
        let path = PathBuf::from(p);
        match sha256_file(&path) {
            Ok(h) => println!("{h}  {p}"),
            Err(e) => eprintln!("{p}: {e}"),
        }
    }
    Ok(())
}

fn cmd_doctor() -> Result<(), String> {
    println!("winject doctor  ({})", now_stamp());
    let checks: [(&str, &str, &[&str]); 4] = [
        ("dism.exe", "/English", &["/English", "/?"]),
        ("reg.exe", "present", &["/?"]),
        ("certutil.exe", "present", &["-?"]),
        ("wimlib-imagex.exe", "absent", &[]),
    ];
    for (exe, _, args) in checks {
        let res = if args.is_empty() {
            Err("not on PATH".to_string())
        } else {
            run(exe, args).map(|_| ())
        };
        match res {
            Ok(_) => println!("  ok       {exe}"),
            Err(e) => println!("  missing  {exe}  ({})", e.lines().next().unwrap_or("")),
        }
    }
    let admin = run("net.exe", &["session"]).is_ok();
    println!(
        "  {}  elevated (DISM offline servicing and reg load need it)",
        if admin { "ok     " } else { "NO     " }
    );
    println!("  note     solid LZMS ESD export requires wimlib; DISM only does non-solid recovery.");
    Ok(())
}

fn cmd_selftest() -> Result<(), String> {
    let vectors: &[(&[u8], &str)] = &[
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];
    for (input, want) in vectors {
        let got = sha256::digest_hex(input);
        if &got != want {
            return Err(format!("sha256 selftest failed for {:?}: {got}", std::str::from_utf8(input)));
        }
    }
    println!("sha256 selftest passed ({} vectors)", vectors.len());
    let cases = [
        ("Windows\\explorer.exe", true),
        ("..\\escape.exe", false),
        ("C:\\Windows\\explorer.exe", false),
        ("Windows\\..\\Windows", false),
    ];
    for (p, ok) in cases {
        let res = plan::join_checked(Path::new("F:\\mount"), p);
        let accepted = res.is_ok();
        if accepted != ok {
            return Err(format!("path guard rejected the wrong thing: {p} -> {accepted}"));
        }
    }
    println!("path guard selftest passed ({} cases)", cases.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn flags_come_in_three_shapes_and_positionals_stay_positional() {
        let a = parse_args(&argv(&[
            "inject", "--plan", "plans/a.tsv", "--root=F:/image", "--dry-run", "extra",
        ]));
        assert_eq!(a.positional, vec!["inject".to_string(), "extra".to_string()]);
        assert_eq!(a.get("plan"), Some("plans/a.tsv"));
        assert_eq!(a.get("root"), Some("F:/image"));
        assert!(a.has("dry-run"));
        assert!(!a.has("plan"));
        // A flag with no value must not steal the next flag as its value.
        let b = parse_args(&argv(&["verify", "--strict", "--root", "F:/image"]));
        assert!(b.has("strict"));
        assert_eq!(b.get("root"), Some("F:/image"));
        // Trailing flag with nothing after it is a boolean, not a flag with an empty value.
        let c = parse_args(&argv(&["hash", "--dry-run", "F:/a.dll"]));
        assert!(c.has("dry-run"));
        assert_eq!(c.get("dry-run"), None);
        assert_eq!(c.positional, vec!["hash".to_string(), "F:/a.dll".to_string()]);
        // A valued flag still takes its value, and only in the two documented shapes.
        let d = parse_args(&argv(&["inject", "--root", "F:/image", "--report=r.json", "--dry-run"]));
        assert_eq!(d.get("root"), Some("F:/image"));
        assert_eq!(d.get("report"), Some("r.json"));
        assert!(d.has("dry-run"));
    }

    #[test]
    fn a_missing_required_flag_names_the_command_that_wanted_it() {
        let a = parse_args(&argv(&["inject", "--plan", "x.tsv"]));
        let e = a.need("root", "inject").unwrap_err();
        assert_eq!(e, "inject: --root is required");
        assert_eq!(a.need("plan", "inject").unwrap(), PathBuf::from("x.tsv"));
    }

    #[test]
    fn every_command_the_help_lists_is_one_dispatch_accepts() {
        // Help and dispatch drift apart silently otherwise: a plan author reads the help, types the verb,
        // and gets "unknown command" while standing in front of an applied image.
        let advertised: Vec<&str> = HELP
            .lines()
            .filter_map(|l| l.strip_prefix("  "))
            .filter_map(|l| l.split(|c: char| !c.is_alphanumeric()).next())
            .filter(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase()))
            .filter(|w| matches!(w.to_string().as_str(), "probe" | "apply" | "inject" | "verify"
                | "unattend" | "capture" | "export" | "scrub" | "hash" | "doctor" | "selftest"))
            .collect();
        for verb in ["probe", "apply", "inject", "verify", "unattend", "capture", "export", "scrub",
                     "hash", "doctor", "selftest"] {
            assert!(advertised.contains(&verb), "help does not document {verb}");
        }
        assert_eq!(dispatch("definitely-not-a-command", &parse_args(&argv(&[]))).unwrap_err(),
                   "unknown command \"definitely-not-a-command\" (try: winject --help)");
    }

    #[test]
    fn a_registry_kind_becomes_the_type_reg_exe_expects() {
        assert_eq!(reg_type(&RegKind::Dword), "REG_DWORD");
        assert_eq!(reg_type(&RegKind::Sz), "REG_SZ");
        assert_eq!(reg_type(&RegKind::ExpandSz), "REG_EXPAND_SZ");
        assert_eq!(reg_type(&RegKind::MultiSz), "REG_MULTI_SZ");
    }

    #[test]
    fn a_report_row_stays_one_json_object_even_with_a_path_in_it() {
        let r = row("file", r"F:\image\Windows\System32\A.dll", "failed", "copy error: 拒绝访问\nline 2");
        assert!(r.starts_with("{\"kind\":\"file\"") && r.ends_with('}'), "{r}");
        assert!(r.contains(r"F:\\image\\Windows\\System32\\A.dll"), "{r}");
        assert!(r.contains("\\nline 2"), "{r}");
        assert_eq!(r.matches('"').count(), 16, "{r}");
    }
}
