// Fixture for tools/isa-check.py: real encodings, assembled rather than hand-typed.
//
// Each probe is a mnemonic inside `.arch_extension`, so llvm-mc produces the bytes.  Typing
// VEX/EVEX by hand is not workable - the first version of this file put mmmmm in the wrong
// byte, and four of the sixteen probes were invalid encodings no disassembler can show, which
// looked exactly like the scanner being blind.
//
// All probes live in ONE #[inline(never)] function that main() references; separate
// #[no_mangle] functions per probe did not survive codegen.  The `ret` after each probe keeps
// the linear sweep on an instruction boundary.
use core::arch::asm;

#[inline(never)]
#[no_mangle]
pub extern "C" fn exotic() {
    unsafe {
        // SSE4.1
        asm!(".arch_extension sse4.1", "pextrb ecx, xmm0, 2", "ret", options(nostack));
        asm!(".arch_extension sse4.1", "pextrq rax, xmm0, 2", "ret", options(nostack));
        asm!(".arch_extension sse4.1", "blendvps xmm0, xmm2, xmm0", "ret", options(nostack));
        // PEXTRW exists twice with the same mnemonic: the SSE2 form (66 0F C5 /r ib) stores into a
        // GPR or a word in memory and is legal on K10, the SSE4.1 form (66 F2 0F C5 /r ib) moves
        // into an XMM and is not.  Counting operands cannot tell them apart - both take three -
        // which is exactly the bug these two probes pin down: with the operand-count rule the
        // scanner filed 190 ordinary SSE2 instructions per binary as K10 faults.
        //
        // The SSE4.1 form is deliberately NOT planted because nothing can produce or read it:
        // llvm-mc rejects "pextrw xmm0, xmm1, 2" ("invalid operand for instruction") and capstone
        // 5 does not decode 66 F2 0F C5 at all, so it would be a probe of the toolchain, not of
        // the scanner.  What covers it instead is tools/test-winject.sh section 9 counting the
        // byte pair "f2 0f c5" in the binary under test - if a real image contains that sequence,
        // capstone skips it as a resync rather than reporting it, and the count has to be zero.
        asm!(".arch_extension sse2", "pextrw eax, xmm0, 2", "ret", options(nostack));
        asm!(".arch_extension sse2", "pextrw word ptr [rcx], xmm0, 2", "ret", options(nostack));
        // SSSE3 - the gap this fixture was written to close.  A K10 has SSE3 and SSE4a but not
        // SSSE3, so pshufb and palignr raise #UD exactly like an SSE4.1 instruction does; they
        // used to be listed as "present on K10" in the scanner and were counted as clean.
        asm!(".arch_extension ssse3", "pshufb xmm0, xmm1", "ret", options(nostack));
        asm!(".arch_extension ssse3", "palignr xmm0, xmm1, 3", "ret", options(nostack));
        // SSE4.2
        asm!(".arch_extension sse4.2", "crc32 rax, rcx", "ret", options(nostack));
        asm!(".arch_extension sse4.2", "pcmpgtq xmm0, xmm1", "ret", options(nostack));
        // AVX / AVX2
        asm!(".arch_extension avx", "vmovups xmm0, xmm1", "ret", options(nostack));
        asm!(".arch_extension avx2", "vpaddd ymm0, ymm1, ymm2", "ret", options(nostack));
        // AVX-512 (EVEX, zmm and k-registers)
        asm!(".arch_extension avx512f", "vmovups zmm0, zmm1", "ret", options(nostack));
        asm!(".arch_extension avx512bw", "kandw k1, k2, k3", "ret", options(nostack));
        // AES-NI - both the legacy SSE form and the VEX form
        asm!(".arch_extension aes", "aesenc xmm0, xmm1", "ret", options(nostack));
        asm!(".arch_extension aes", ".arch_extension avx", "vaesenc xmm0, xmm1, xmm2", "ret",
             options(nostack));
        // PCLMULQDQ - not an AES mnemonic, so a scanner that only knows the AES names calls the
        // carry-less multiply that crc32fast's folding hash uses perfectly legal.  K10 has neither.
        asm!(".arch_extension pclmul", "pclmulqdq xmm0, xmm1, 2", "ret", options(nostack));
        // SHA-NI
        asm!(".arch_extension sha", "sha256msg1 xmm0, xmm1", "ret", options(nostack));
        asm!(".arch_extension sha", "sha256rnds2 xmm0, xmm1", "ret", options(nostack));
        asm!(".arch_extension sha", "sha1msg2 xmm0, xmm1", "ret", options(nostack));
        // BMI1 / BMI2
        asm!(".arch_extension bmi", "bzhi rax, rcx, rdx", "ret", options(nostack));
        asm!(".arch_extension bmi2", "rorx eax, ecx, 29", "ret", options(nostack));
        asm!(".arch_extension bmi2", "pext rax, rcx, rdx", "ret", options(nostack));
        // byte swap, random, XSAVE family
        asm!(".arch_extension movbe", "movbe eax, dword ptr [rcx]", "ret", options(nostack));
        asm!(".arch_extension rdrnd", "rdrand eax", "ret", options(nostack));
        asm!(".arch_extension rdseed", "rdseed eax", "ret", options(nostack));
        asm!(".arch_extension xsave", "xgetbv", "ret", options(nostack));
        // TZCNT does not fault on K10, it silently runs as BSF - a separate category on purpose
        asm!(".arch_extension abm", "tzcnt rax, rcx", "ret", options(nostack));
        std::hint::black_box(&() as *const ());
    }
}

fn main() {
    if std::env::args().count() > 99 {
        exotic();
    }
    println!("isaprobe-exotic: the encodings in exotic() are never executed");
}
