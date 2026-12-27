// dispatchprobe - a Rust binary whose AVX2 kernels are gated by a *variable*, not by a call.
//
// tools/crt-dispatch.py originally only credited a guard it could see inside the faulting function
// itself.  That fits the MSVC CRT (memcpy compares `__isa_available` directly) and not much else:
// Rust writes the feature decision as "read a global, compare it, then call the kernel", so the
// guard lives one frame up and the kernel looks unexplained.  This fixture is the smallest program
// that separates the shapes, and it is built so isa-check's call-graph walk cannot do the job by
// itself - the CPUID probe and the dispatch are siblings called from main, never caller and callee,
// so no number of hops from a CPUID function reaches a kernel.
//
//   kernel_avx2      reached by a guarded call      -> DISPATCHED-BY-CALLER (names s2c_isa_available)
//   kernel_avx2_b    reached by an unguarded call   -> CALLER-UNGUARDED
//   kernel_avx2_c    reached only by a tail jump    -> NO-DIRECT-CALLER
//   kernel_avx2_d    reached after a call to a      -> DISPATCHED-BY-CALLER, but only because the
//                    function named detect_features_  *caller-side probe by name* path: it contains
//                    probe                            no CPUID instruction at all
//
// The fourth case exists because Rust's real dispatcher is `is_x86_feature_detected!`, which calls
// `std_detect::detect::cache::detect_and_cache_features`.  That function runs CPUID only once and
// caches the answer, so a caller can be correctly gated with no `cpuid` in reach of the window -
// nothing but the callee's *name* proves the CPU was asked.  `detect_features_probe` below is a fake
// in exactly that shape: no CPUID, only a static read, which keeps the fixture's other property true
// (isa-check's CPUID walk still cannot reach any kernel, so `cpuid_reachable=False` holds).
//
// The third case is the honest limit of a call-graph tool: LLVM turns "return the result of the
// kernel" into `jmp`, and a jmp leaves no edge, so a perfectly well-dispatched kernel can still
// look unexplained here.  `s2c_isa_available` matches the ISA_VARS pattern on purpose, under a name
// that cannot be confused with a linked-in `__isa_available`.
//
// Build (the map is what lets the tool name the variable):
//   RUSTFLAGS="-C link-arg=/MAP:work\\dispatchprobe.map" cargo build --release --offline
// Each kernel keeps a heap local so it needs real unwind info; without an entry in .pdata nothing
// can bound its body, which is itself worth seeing.
use std::sync::atomic::{AtomicU32, Ordering};

#[no_mangle]
pub static s2c_isa_available: AtomicU32 = AtomicU32::new(0);

/// The only function in this binary that executes CPUID.  Nothing calls the SIMD kernels from here,
/// which is the whole point: the link between the probe and the kernel is a static, not an edge.
#[inline(never)]
fn probe() -> u32 {
    let held = vec![0u8; 8];
    let f = std::arch::x86_64::__cpuid(7);
    let v = if f.ebx & (1 << 5) != 0 { 3 } else { 0 };
    s2c_isa_available.store(v, Ordering::Relaxed);
    held[0] as u32 | v
}

#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn kernel_avx2(p: *const u8, n: usize) -> u64 {
    let held = vec![3u8; 64];
    let mut acc = 0u64;
    let mut i = 0usize;
    while i + 32 <= n {
        let v = std::arch::x86_64::_mm256_loadu_si256(p.add(i) as *const std::arch::x86_64::__m256i);
        let s = std::arch::x86_64::_mm256_maddubs_epi16(v, std::arch::x86_64::_mm256_set1_epi8(3));
        acc = acc.wrapping_add(std::arch::x86_64::_mm256_extract_epi64::<0>(s) as u64);
        i += 32;
    }
    acc.wrapping_add(held[0] as u64)
}

#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn kernel_avx2_b(p: *const u8, n: usize) -> u64 {
    let held = vec![5u8; 64];
    let mut acc = 0u64;
    let mut i = 0usize;
    while i + 32 <= n {
        let v = std::arch::x86_64::_mm256_loadu_si256(p.add(i) as *const std::arch::x86_64::__m256i);
        let r = std::arch::x86_64::_mm256_permute4x64_epi64::<0b10_00_11_01>(v);
        acc = acc.wrapping_add(std::arch::x86_64::_mm256_extract_epi64::<0>(r) as u64);
        i += 32;
    }
    acc.wrapping_add(held[0] as u64)
}

#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn kernel_avx2_c(p: *const u8, n: usize) -> u64 {
    let held = vec![7u8; 64];
    let mut acc = 0u64;
    let mut i = 0usize;
    while i + 32 <= n {
        let v = std::arch::x86_64::_mm256_loadu_si256(p.add(i) as *const std::arch::x86_64::__m256i);
        let s = std::arch::x86_64::_mm256_madd_epi16(v, std::arch::x86_64::_mm256_set1_epi16(1));
        acc = acc.wrapping_add(std::arch::x86_64::_mm256_extract_epi64::<0>(s) as u64);
        i += 32;
    }
    acc.wrapping_add(held[0] as u64)
}

#[inline(never)]
#[target_feature(enable = "avx2")]
unsafe fn kernel_avx2_d(p: *const u8, n: usize) -> u64 {
    let held = vec![9u8; 64];
    let mut acc = 0u64;
    let mut i = 0usize;
    while i + 32 <= n {
        let v = std::arch::x86_64::_mm256_loadu_si256(p.add(i) as *const std::arch::x86_64::__m256i);
        let s = std::arch::x86_64::_mm256_madd_epi16(v, std::arch::x86_64::_mm256_set1_epi16(3));
        acc = acc.wrapping_add(std::arch::x86_64::_mm256_extract_epi64::<1>(s) as u64);
        i += 32;
    }
    acc.wrapping_add(held[0] as u64)
}

#[inline(never)]
fn kernel_base(p: *const u8, n: usize) -> u64 {
    let mut acc = 0u64;
    for i in 0..n {
        // SAFETY: every caller passes a live buffer of at least n bytes.
        unsafe { acc = acc.wrapping_add(*p.add(i) as u64 * 3) };
    }
    acc
}

/// The dispatched path: reads the variable, compares, and only then calls the kernel.  The
/// `black_box` is what keeps this a `call` instead of a sibling `jmp`.
#[inline(never)]
fn dispatch(p: *const u8, n: usize) -> u64 {
    let r = if s2c_isa_available.load(Ordering::Relaxed) > 2 {
        unsafe { kernel_avx2(p, n) }
    } else {
        kernel_base(p, n)
    };
    std::hint::black_box(&r);
    r
}

/// Second kernel, same calling shape, but this caller never looks at a feature variable.  The tool
/// must still call it out instead of assuming that everything with an AVX2 kernel is dispatched.
#[inline(never)]
fn unguarded(p: *const u8, n: usize) -> u64 {
    let r = unsafe { kernel_avx2_b(p, n) };
    std::hint::black_box(&r);
    r.wrapping_add(1)
}

/// Third kernel, reached by `jmp` (the result is returned directly), so no call edge exists.
#[inline(never)]
fn jump_only(p: *const u8, n: usize) -> u64 {
    if s2c_isa_available.load(Ordering::Relaxed) > 2 {
        unsafe { kernel_avx2_c(p, n) }
    } else {
        kernel_base(p, n)
    }
}

/// A stand-in for `std_detect::detect::cache::detect_and_cache_features`.  Deliberately contains no
/// CPUID instruction - a real detector runs it once and serves the cached answer afterwards, so the
/// only evidence that the CPU was asked is the name.  `no_mangle` keeps that name in the linker map.
#[no_mangle]
#[inline(never)]
pub extern "system" fn detect_features_probe() -> u32 {
    let held = vec![11u8; 8];
    s2c_isa_available.store(if held[0] == 11 { 3 } else { 0 }, Ordering::Relaxed);
    s2c_isa_available.load(Ordering::Relaxed)
}

/// Fourth kernel: the caller asks a detector *by call*, never reads a variable, so only the callee
/// name can credit it.  Without `black_box` this collapses into a tail call and loses its edge.
#[inline(never)]
fn dispatch_via_probe_call(p: *const u8, n: usize) -> u64 {
    detect_features_probe();
    let r = unsafe { kernel_avx2_d(p, n) };
    std::hint::black_box(&r);
    r
}

fn main() {
    probe();  // the variable must be raised before any dispatch runs
    let buf = [7u8; 128];
    let ptr = buf.as_ptr();
    let n = std::hint::black_box(128);
    let a = std::hint::black_box(dispatch(ptr, n));
    let b = std::hint::black_box(unguarded(ptr, n));
    let c = std::hint::black_box(jump_only(ptr, n));
    let d = std::hint::black_box(dispatch_via_probe_call(ptr, n));
    println!("dispatched={} unguarded={} jumped={} probed={} isa={}", a, b, c, d,
             s2c_isa_available.load(Ordering::Relaxed));
}
