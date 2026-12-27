use std::arch::x86_64::{__cpuid, __cpuid_count};

fn leaf(l: u32) -> (u32, u32, u32, u32) {
    unsafe { let r = __cpuid(l); (r.eax, r.ebx, r.ecx, r.edx) }
}
fn sub(l: u32, s: u32) -> (u32, u32, u32, u32) {
    unsafe { let r = __cpuid_count(l, s); (r.eax, r.ebx, r.ecx, r.edx) }
}
fn bit(v: u32, i: u32) -> bool {
    v & (1 << i) != 0
}
fn mark(ok: bool) -> &'static str {
    if ok {
        "[OK]     "
    } else {
        "[MISSING]"
    }
}
fn line(name: &str, ok: bool, note: &str) {
    println!("{} {:<14} {}", mark(ok), name, note);
}
fn pair(label: &str, value: &str) -> String {
    format!("{label:<28}{value}")
}

/// The dwords this tool reads, already guarded for the leaves the CPU does not implement. An absent
/// leaf is fed on as zero, so "the CPU does not report it" cannot be mistaken for a feature.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Regs {
    max: u32,
    ext: u32,
    c1: u32,
    ce: u32,
    de: u32,
    b7: u32,
}

impl Regs {
    fn assemble(max: u32, ext: u32, c1: u32, ce: u32, de: u32, b7: u32) -> Self {
        let has_ext = ext >= 0x8000_0001;
        Regs {
            max,
            ext,
            c1,
            ce: if has_ext { ce } else { 0 },
            de: if has_ext { de } else { 0 },
            b7: if max >= 7 { b7 } else { 0 },
        }
    }

    fn probe() -> Self {
        let max = leaf(0).0;
        let ext = leaf(0x8000_0000).0;
        let (_, _, c1, _) = sub(1, 0);
        let (_, _, ce, de) = if ext >= 0x8000_0001 { leaf(0x8000_0001) } else { (0, 0, 0, 0) };
        let (_, b7, _, _) = if max >= 7 { sub(7, 0) } else { (0, 0, 0, 0) };
        Regs::assemble(max, ext, c1, ce, de, b7)
    }
}

/// One boolean per CPUID bit a Windows install gate looks at. The tests feed one bit at a time, so
/// an off-by-one or a read from the wrong register shows up as a failure rather than as a wrong
/// verdict handed to somebody standing at a machine.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Features {
    long_mode: bool,
    nx: bool,
    cmpxchg16b: bool,
    lahf: bool,
    popcnt: bool,
    sse3: bool,
    ssse3: bool,
    sse41: bool,
    sse42: bool,
    sse4a: bool,
    aes: bool,
    avx: bool,
    bmi1: bool,
    bmi2: bool,
}

impl Features {
    fn read(r: &Regs) -> Self {
        Features {
            long_mode: bit(r.de, 29),
            nx: bit(r.de, 20),
            cmpxchg16b: bit(r.c1, 13),
            lahf: bit(r.ce, 0),
            popcnt: bit(r.c1, 23) || bit(r.ce, 5),
            sse3: bit(r.c1, 0),
            ssse3: bit(r.c1, 9),
            sse41: bit(r.c1, 19),
            sse42: bit(r.c1, 20),
            sse4a: bit(r.ce, 11),
            aes: bit(r.c1, 25),
            avx: bit(r.c1, 28),
            bmi1: bit(r.b7, 3),
            bmi2: bit(r.b7, 8),
        }
    }
}

/// The two bases this project ships against gate on different instruction sets and the answer for
/// the target board differs between them, so they are computed separately instead of folded into
/// one "is this CPU OK" flag.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Verdict {
    /// The set every 64-bit Windows since 8.0 needs; no registry key replaces it.
    classic: bool,
    /// ntoskrnl.exe in the SV09 / 29716 image executes POPCNT, so that image needs it as well.
    sv09_boots: bool,
    /// Setup's own processor check on that image, which is a different question from whether the
    /// kernel would run.
    sv09_installs: bool,
    /// A 19044-era base: neither SSE4.2 nor POPCNT nor SSSE3 gates it.
    ltsc_boots: bool,
}

impl Verdict {
    fn of(f: &Features) -> Self {
        let classic = f.long_mode && f.nx && f.cmpxchg16b && f.lahf;
        Verdict {
            classic,
            sv09_boots: classic && f.popcnt,
            sv09_installs: classic && f.sse42,
            ltsc_boots: classic,
        }
    }

    /// The verdict block as lines, so the exact wording a person reads at the board is testable.
    fn report(&self, f: &Features) -> Vec<String> {
        let mut out = Vec::new();
        out.push(pair(
            "classic Windows 11 gates",
            if self.classic {
                "present (x86-64, NX, CMPXCHG16B, LAHF/SAHF)"
            } else {
                "NOT present - no registry bypass can help"
            },
        ));
        out.push(pair(
            "POPCNT",
            if f.popcnt {
                "present, the kernel in the 29716 image will run"
            } else {
                "missing, ntoskrnl.exe of that image faults at boot"
            },
        ));
        out.push(pair(
            "SSE4.2",
            if f.sse42 {
                "present, Setup's processor check passes on its own"
            } else {
                "missing, Setup stops with 'processor does not support a critical feature'"
            },
        ));
        if !f.sse42 {
            out.push("        the kernel of that image may still load and boot, but nothing in the".into());
            out.push("        registry, the answer file or LabConfig makes Setup accept it".into());
        }
        if !f.ssse3 {
            out.push(pair("SSSE3", "missing, which gates neither base"));
            out.push("        it is not a Windows requirement; it is what the released Arke/Argus".into());
            out.push("        binaries execute unconditionally, so here only components rebuilt at the".into());
            out.push("        x86-64 baseline can run - tools/isa-check.py decides that per binary".into());
        }
        out.push(String::new());
        out.push(pair(
            "SV09 / 29716 image",
            if self.sv09_boots { "BOOTABLE" } else { "NOT BOOTABLE - use a 19044-era base instead" },
        ));
        out.push(pair(
            "SV09 / 29716 Setup check",
            if self.sv09_installs {
                "PASS"
            } else {
                "FAIL - Setup will refuse to install it here even though the kernel would load"
            },
        ));
        out.push(pair(
            "Windows 10 19044-era base",
            if self.ltsc_boots {
                "BOOTABLE - SSE4.2 and POPCNT are not required there (check the user-mode binaries with tools/isa-check.py)"
            } else {
                "NOT BOOTABLE - the classic x86-64/NX/CMPXCHG16B/LAHF set is missing"
            },
        ));
        out.push(String::new());
        out.push(if self.sv09_boots {
            "BOOTABLE ON THIS CPU (the exit code describes the SV09 / 29716 image)".to_string()
        } else if self.ltsc_boots {
            "NOT BOOTABLE FOR THE SV09 IMAGE, but this CPU does meet a 19044-era base - not a wasted trip"
                .to_string()
        } else {
            "NOT BOOTABLE ON THIS CPU".to_string()
        });
        out
    }
}

/// CPUID vendor string: the twelve bytes arrive split across EBX, EDX, ECX, in that order.
fn vendor_string(max: u32, ebx: u32, edx: u32, ecx: u32) -> String {
    if max < 1 {
        return String::from("unknown");
    }
    let mut raw = Vec::with_capacity(12);
    for w in [ebx, edx, ecx] {
        raw.extend_from_slice(&w.to_le_bytes());
    }
    if let Some(n) = raw.iter().position(|&x| x == 0) {
        raw.truncate(n);
    }
    String::from_utf8_lossy(&raw).into_owned()
}

/// CPUID brand string: leaves 0x8000_0002..=0x8000_0004, forty-eight bytes, NUL-padded.
fn brand_string(leaves: &[(u32, u32, u32, u32)]) -> String {
    let mut raw = Vec::with_capacity(16);
    for (a, b, c, d) in leaves {
        for w in [*a, *b, *c, *d] {
            raw.extend_from_slice(&w.to_le_bytes());
        }
    }
    if let Some(n) = raw.iter().position(|&x| x == 0) {
        raw.truncate(n);
    }
    String::from_utf8_lossy(&raw).trim().to_string()
}

fn main() {
    let r = Regs::probe();
    let (_, v_ebx, v_ecx, v_edx) = leaf(0);
    let vendor = vendor_string(r.max, v_ebx, v_edx, v_ecx);
    let brand = if r.ext >= 0x8000_0004 {
        brand_string(&[leaf(0x8000_0002), leaf(0x8000_0003), leaf(0x8000_0004)])
    } else {
        String::new()
    };
    let f = Features::read(&r);
    let v = Verdict::of(&f);

    println!("cpucheck - CPUID feature bits for the Windows 11 hardware gates");
    println!("vendor : {vendor}");
    if !brand.is_empty() {
        println!("cpu    : {brand}");
    }
    println!("leaves : 0x{:x} basic, 0x{:x} extended", r.max, r.ext);
    println!();

    line("x86-64", f.long_mode, "long mode (0x80000001:EDX[29])");
    line("NX", f.nx, "no-execute page protection (0x80000001:EDX[20])");
    line("CMPXCHG16B", f.cmpxchg16b, "required by every 64-bit Windows (1:ECX[13])");
    line("LAHF/SAHF", f.lahf, "required by every 64-bit Windows (80000001:ECX[0])");
    line("POPCNT", f.popcnt, "the 29716 kernel uses it (1:ECX[23] or AMD ABM 80000001:ECX[5])");
    line("SSE4.2", f.sse42, "Setup on the 29716 image refuses without it (1:ECX[20])");
    line("SSE4.1", f.sse41, "not a Windows gate, listed for reference (1:ECX[19])");
    if vendor.contains("AMD") {
        line("SSE4a", f.sse4a, "AMD K10 only, does NOT satisfy the SSE4.2 check (80000001:ECX[11])");
    }
    line("SSSE3", f.ssse3, "not a Windows gate; the released Arke/Argus use it (1:ECX[9])");
    line("SSE3", f.sse3, "K10 has it; the floor for rebuilt components (1:ECX[0])");
    line("AES-NI", f.aes, "the released Arke/Argus contain AES/SSE4.1/AVX paths (1:ECX[25])");
    line("AVX", f.avx, "not required by Windows, required by some drivers (1:ECX[28])");
    line("BMI1", f.bmi1, "7:EBX[3]");
    line("BMI2", f.bmi2, "7:EBX[8]");
    println!();
    println!("--- verdict ---");
    for l in v.report(&f) {
        println!("{l}");
    }
    std::process::exit(if v.sv09_boots { 0 } else { 1 });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs(c1: u32, ce: u32, de: u32, b7: u32) -> Regs {
        Regs::assemble(0x16, 0x8000_0008, c1, ce, de, b7)
    }

    fn find(lines: &[String], label: &str) -> String {
        lines
            .iter()
            .find(|l| l.starts_with(label))
            .unwrap_or_else(|| panic!("no line starting with {label:?} in {lines:?}"))
            .clone()
    }

    /// Feed exactly one bit and check which name lights up. This is the test that catches a read
    /// from the wrong register, or a bit number off by one.
    #[test]
    fn each_named_feature_comes_from_the_bit_the_manuals_print() {
        //             leaf 1:ECX  80000001:ECX  80000001:EDX  leaf 7:EBX  name
        let cases: [(u32, u32, u32, u32, &str); 15] = [
            (0, 0, 1 << 29, 0, "long_mode"),
            (0, 0, 1 << 20, 0, "nx"),
            (1 << 13, 0, 0, 0, "cmpxchg16b"),
            (0, 1 << 0, 0, 0, "lahf"),
            (1 << 23, 0, 0, 0, "popcnt"),
            (0, 1 << 5, 0, 0, "popcnt"),
            (1 << 0, 0, 0, 0, "sse3"),
            (1 << 9, 0, 0, 0, "ssse3"),
            (1 << 19, 0, 0, 0, "sse41"),
            (1 << 20, 0, 0, 0, "sse42"),
            (0, 1 << 11, 0, 0, "sse4a"),
            (1 << 25, 0, 0, 0, "aes"),
            (1 << 28, 0, 0, 0, "avx"),
            (0, 0, 0, 1 << 3, "bmi1"),
            (0, 0, 0, 1 << 8, "bmi2"),
        ];
        for (c1, ce, de, b7, want) in cases {
            let f = Features::read(&regs(c1, ce, de, b7));
            let all = [
                ("long_mode", f.long_mode),
                ("nx", f.nx),
                ("cmpxchg16b", f.cmpxchg16b),
                ("lahf", f.lahf),
                ("popcnt", f.popcnt),
                ("sse3", f.sse3),
                ("ssse3", f.ssse3),
                ("sse41", f.sse41),
                ("sse42", f.sse42),
                ("sse4a", f.sse4a),
                ("aes", f.aes),
                ("avx", f.avx),
                ("bmi1", f.bmi1),
                ("bmi2", f.bmi2),
            ];
            let on: Vec<&str> = all.iter().filter(|(_, v)| *v).map(|(n, _)| *n).collect();
            assert_eq!(on, vec![want], "one bit set in c1={c1:#x} ce={ce:#x} de={de:#x} b7={b7:#x}");
        }
    }

    /// AMD Phenom II X4 955 "Deneb" - the board this media is built for. K10: SSE3, SSE4a, ABM
    /// (POPCNT/LZCNT), CMPXCHG16B, NX, long mode; no SSSE3, no SSE4.1, no SSE4.2, no AVX, no AES.
    fn deneb() -> Features {
        let c1 = (1 << 0) | (1 << 13) | (1 << 23);
        let ce = (1 << 0) | (1 << 5) | (1 << 11);
        let de = (1 << 20) | (1 << 29);
        Features::read(&regs(c1, ce, de, 0))
    }

    #[test]
    fn the_target_board_boots_a_19044_base_even_with_neither_sse4_2_nor_ssse3() {
        let f = deneb();
        assert!(f.sse3 && f.sse4a && f.popcnt && f.cmpxchg16b && f.nx && f.long_mode && f.lahf);
        assert!(!f.ssse3 && !f.sse41 && !f.sse42 && !f.aes && !f.avx && !f.bmi1 && !f.bmi2);
        let v = Verdict::of(&f);
        assert!(v.classic);
        // The bug this pins: SSSE3 used to be part of the 19044 requirement, which told a Deneb owner
        // that the base written for their own board was unusable. SSSE3 is not a Windows gate.
        assert!(v.ltsc_boots, "a K10 board must read BOOTABLE for the 19044-era base");
        assert!(v.sv09_boots, "the 29716 kernel needs POPCNT, which K10 has");
        assert!(!v.sv09_installs, "Setup on the 29716 image still refuses without SSE4.2");
    }

    #[test]
    fn the_words_printed_at_the_board_do_not_call_the_target_cpu_dead() {
        let f = deneb();
        let out = Verdict::of(&f).report(&f);
        let ltsc = find(&out, "Windows 10 19044-era base");
        assert!(ltsc.contains("BOOTABLE") && !ltsc.contains("NOT BOOTABLE"), "{ltsc}");
        let setup = find(&out, "SV09 / 29716 Setup check");
        assert!(setup.contains("FAIL"), "{setup}");
        assert!(find(&out, "SV09 / 29716 image").contains("BOOTABLE"));
        assert!(find(&out, "SSSE3").contains("gates neither base"));
        let last = out.last().unwrap();
        assert!(last.contains("BOOTABLE ON THIS CPU"), "{last}");
        // Exit code 0 is about the 29716 image; the line has to say so, or a reader takes it as a
        // verdict on the stick they actually built.
        assert!(last.contains("exit code describes the SV09 / 29716 image"), "{last}");
        // Printed so `cargo test -- --nocapture` shows the wording a person reads at the board.
        println!("--- what a K10 board would see ---\n{}", out.join("\n"));
    }

    #[test]
    fn amd_abm_alone_counts_as_popcnt_because_both_vendor_docs_list_it() {
        let intel = Features::read(&regs((1 << 13) | (1 << 23), 1 << 0, (1 << 29) | (1 << 20), 0));
        let amd_only = Features::read(&regs(1 << 13, (1 << 0) | (1 << 5), (1 << 29) | (1 << 20), 0));
        assert!(intel.popcnt && amd_only.popcnt);
        assert!(Verdict::of(&amd_only).sv09_boots);
        // Neither bit: the 29716 kernel faults at boot while the classic set is still met.
                let none = Features::read(&regs(1 << 13, (1 << 0) | (1 << 11), (1 << 29) | (1 << 20), 0));
        assert!(!none.popcnt && none.cmpxchg16b && none.lahf, "the vector must meet the classic set");
        let v = Verdict::of(&none);
        assert!(v.classic && !v.sv09_boots && v.ltsc_boots);
        let out = v.report(&none);
        assert!(find(&out, "POPCNT").contains("faults at boot"));
        // ... and the banner must not read as "this CPU is dead" when the 19044 base does run.
        assert!(out.last().unwrap().contains("not a wasted trip"));
    }

    #[test]
    fn sse4a_is_not_sse42_however_amd_the_cpu_is() {
        let f = Features::read(&regs(0, 1 << 11, 1 << 29, 0));
        assert!(f.sse4a && !f.sse42);
        assert!(!Verdict::of(&f).sv09_installs);
    }

    #[test]
    fn a_cpu_without_the_classic_set_fails_both_bases_and_says_which_half_is_missing() {
        // Early K8 (Athlon 64 before revision E6): long mode and NX, but no CMPXCHG16B and no LAHF.
        let f = Features::read(&regs(0, 0, (1 << 29) | (1 << 20), 0));
        let v = Verdict::of(&f);
        assert!(!v.classic && !v.sv09_boots && !v.ltsc_boots);
        let out = v.report(&f);
        assert!(find(&out, "classic Windows 11 gates").contains("NOT present"));
        assert!(find(&out, "Windows 10 19044-era base").contains("NOT BOOTABLE"));
        assert!(out.last().unwrap().contains("NOT BOOTABLE ON THIS CPU"));
    }

    #[test]
    fn a_leaf_the_cpu_does_not_report_is_zeroed_rather_than_read() {
        // Every bit set in the raw dwords, but no extended leaves and no leaf 7, so long mode, NX,
        // SSE4a, LAHF and BMI must not be claimed.
        let r = Regs::assemble(0, 0, u32::MAX, u32::MAX, u32::MAX, u32::MAX);
        assert_eq!((r.ce, r.de, r.b7), (0, 0, 0));
        let f = Features::read(&r);
        assert!(!f.long_mode && !f.nx && !f.lahf && !f.sse4a && !f.bmi1 && !f.bmi2);
        assert!(!Verdict::of(&f).classic);
        // Extended leaves present but only basic leaf 6: BMI still has to read as missing.
        let r = Regs::assemble(6, 0x8000_0008, 0, 0, (1 << 29) | (1 << 20), (1 << 3) | (1 << 8));
        let f = Features::read(&r);
        assert!(f.long_mode && f.nx && !f.bmi1 && !f.bmi2);
        assert!(!Verdict::of(&f).classic, "CMPXCHG16B and LAHF are not in this vector");
    }

    #[test]
    fn the_vendor_string_is_ebx_edx_ecx_not_another_order_that_happens_to_look_right() {
        // EBX = "Genu", EDX = "ineI", ECX = "ntel", and the same for AMD's "Authenti" + "cAMD".
        let intel = vendor_string(
            0x16,
            u32::from_le_bytes(*b"Genu"),
            u32::from_le_bytes(*b"ineI"),
            u32::from_le_bytes(*b"ntel"),
        );
        let amd = vendor_string(
            0x20,
            u32::from_le_bytes(*b"Auth"),
            u32::from_le_bytes(*b"enti"),
            u32::from_le_bytes(*b"cAMD"),
        );
        assert_eq!(intel, "GenuineIntel");
        assert_eq!(amd, "AuthenticAMD");
        assert!(amd.contains("AMD"));
        assert!(!intel.contains("AMD"));
        // No leaf 0, and a vendor with an embedded NUL, must not panic.
        assert_eq!(vendor_string(0, 0, 0, 0), "unknown");
        assert_eq!(vendor_string(1, 0, 0, 0), "");
    }

    /// The three brand leaves as CPUID hands them back: 48 bytes, space or NUL padded.
    fn leaves_of(bytes: &[u8]) -> Vec<(u32, u32, u32, u32)> {
        let mut raw = bytes.to_vec();
        raw.resize(48, b' ');
        let words: Vec<u32> = raw
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        words.chunks(4).map(|w| (w[0], w[1], w[2], w[3])).collect()
    }

    #[test]
    #[test]
    fn the_brand_string_stops_at_the_nul_instead_of_the_padding() {
        assert_eq!(brand_string(&[(0, 0, 0, 0); 3]), "");
        assert_eq!(brand_string(&leaves_of(b"AMD Phenom(TM)955")), "AMD Phenom(TM)955");
        // A NUL in the middle, with leftovers behind it: the name ends where the NUL is.
        let mut bytes = b"AMD Phenom(TM)955XXXX".to_vec();
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes.extend_from_slice(b"SHOULD NOT APPEAR AT ALL");
        assert_eq!(brand_string(&leaves_of(&bytes)), "AMD Phenom(TM)955XXXX");
        // No NUL anywhere, the way some BIOSes answer: all 48 bytes, trimmed.
        let full = b"AMD Phenom(TM)955                     X";
        assert_eq!(brand_string(&leaves_of(full)), "AMD Phenom(TM)955                     X");
    }

    /// The same dwords read by two independent implementations: this crate's bit numbers and Rust's
    /// own runtime detection. Only meaningful on an x86-64 host, which is where the tests run.
    #[test]
    fn the_bit_positions_agree_with_the_rust_std_detector_on_this_machine() {
        let f = Features::read(&Regs::probe());
        let cases: [(&str, bool, bool); 9] = [
            ("sse3", f.sse3, std::is_x86_feature_detected!("sse3")),
            ("ssse3", f.ssse3, std::is_x86_feature_detected!("ssse3")),
            ("sse4.1", f.sse41, std::is_x86_feature_detected!("sse4.1")),
            ("sse4.2", f.sse42, std::is_x86_feature_detected!("sse4.2")),
            ("popcnt", f.popcnt, std::is_x86_feature_detected!("popcnt")),
            ("aes", f.aes, std::is_x86_feature_detected!("aes")),
            ("avx", f.avx, std::is_x86_feature_detected!("avx")),
            ("cmpxchg16b", f.cmpxchg16b, std::is_x86_feature_detected!("cmpxchg16b")),
            ("bmi1", f.bmi1, std::is_x86_feature_detected!("bmi1")),
        ];
        for (name, ours, std_says) in cases {
            // AMD ABM is a second documented source for POPCNT that std does not consult, so ours may
            // be true where std is false. The reverse would mean a bit read from the wrong place.
            if name == "popcnt" {
                assert!(!std_says || ours, "std detects {name}, cpucheck does not");
            } else {
                assert_eq!(ours, std_says, "cpucheck and std disagree on {name}");
            }
        }
    }

    #[test]
    fn bit_reads_the_top_of_a_dword_too() {
        assert!(bit(1 << 31, 31) && !bit(1 << 31, 0));
        assert!(bit(u32::MAX, 13) && !bit(0, 13));
    }
}
