//! A program that runs every kind of A64 load and store `ttd_origin` tells apart, and the vector
//! instructions around them, for holding what it says of them to a recording: `docs/smoke-test.md`,
//! *Holding `ttd_origin` to a recording*. Ordinary programs run few of these.
//!
//! The check reads the first 150 steps of a sequence, and a system call begins one. So each group
//! below is called straight after one, and is short enough to be read whole. What it loads, stores
//! and compares is new each time, so that an answer that is right by chance is not right for long.
//! It goes round often enough for most of the recording to be this and not the runtime starting.

use std::arch::{is_aarch64_feature_detected, naked_asm};

/// Takes 512 bytes to work on, aligned to 64, and sixteen numbers to work with.
type Group = unsafe extern "C" fn(*mut u64, *const u64);

macro_rules! groups {
    ($($(#[$what:meta])* $name:ident: $($line:literal)+;)+) => {
        $(
            $(#[$what])*
            #[unsafe(naked)]
            unsafe extern "C" fn $name(_block: *mut u64, _seeds: *const u64) {
                naked_asm!(
                    ".arch_extension lse",
                    "ldp x2, x3, [x1]",
                    "ldp x4, x5, [x1, #16]",
                    "ldp x6, x7, [x1, #32]",
                    $($line,)+
                    "ret",
                )
            }
        )+
    };
}

groups! {
    /// One general register, by every way of forming the address.
    singles:
        "str x2, [x0]"
        "str w3, [x0, #8]"
        "strh w4, [x0, #12]"
        "strb w5, [x0, #14]"
        "stur x2, [x0, #17]"
        "str xzr, [x0, #32]"
        "str wzr, [x0, #40]"
        "strh wzr, [x0, #44]"
        "strb wzr, [x0, #46]"
        "add x9, x0, #48"
        "str x3, [x9], #16"
        "str x4, [x9, #8]!"
        "mov x10, #12"
        "str x5, [x0, x10, lsl #3]"
        "str w6, [x0, w10, uxtw #2]"
        "str x0, [x0, #104]"
        "sttr x7, [x0, #112]"
        "stlr x4, [x0]"
        "stlr w5, [x9]"
        "stlrh w6, [x9]"
        "stlrb w7, [x9]"
        "ldr x11, [x0]"
        "ldr w11, [x0, #8]"
        "ldrh w11, [x0, #12]"
        "ldrb w11, [x0, #14]"
        "ldrsb x11, [x0, #14]"
        "ldrsb w11, [x0, #15]"
        "ldrsh x11, [x0, #12]"
        "ldrsh w11, [x0, #10]"
        "ldrsw x11, [x0, #8]"
        "ldur x11, [x0, #17]"
        "ldr x11, [x0, x10, lsl #3]"
        "ldtr x11, [x0, #112]"
        "ldar x11, [x9]"
        "ldar w11, [x9]"
        "ldarh w11, [x9]"
        "ldarb w11, [x9]"
        "ldr x12, [x9], #8"
        "ldr x12, [x9, #-8]!"
        "ldr x9, [x9]";
    /// Two general registers, either of which can be the zero register.
    pairs:
        "stp x2, x3, [x0]"
        "stp w4, w5, [x0, #16]"
        "stp xzr, x6, [x0, #24]"
        "stp x7, xzr, [x0, #40]"
        "stp xzr, xzr, [x0, #56]"
        "stp wzr, w2, [x0, #72]"
        "stp x3, x3, [x0, #80]"
        "stnp x4, x5, [x0, #96]"
        "stnp w6, w7, [x0, #112]"
        "stp x0, x2, [x0, #120]"
        "add x9, x0, #136"
        "stp x2, x3, [x9], #16"
        "stp w4, w5, [x9, #8]!"
        "ldp x11, x12, [x0]"
        "ldp w11, w12, [x0, #16]"
        "ldp xzr, x12, [x0, #24]"
        "ldp x11, xzr, [x0, #40]"
        "ldp wzr, w12, [x0, #72]"
        "ldp w11, wzr, [x0, #72]"
        "ldpsw x11, x12, [x0, #16]"
        "ldpsw xzr, x12, [x0, #112]"
        "ldnp x11, x12, [x0, #96]"
        "ldnp w11, w12, [x0, #112]"
        "ldp x11, x12, [x9], #8"
        "ldp w11, w12, [x9, #-8]!"
        "ldp x9, x12, [x9]";
    /// The exclusive stores, which return a status.
    exclusives:
        "ldxr x11, [x0]"
        "stxr w12, x2, [x0]"
        "ldaxr w11, [x0]"
        "stlxr w12, w3, [x0]"
        "ldxrh w11, [x0]"
        "stxrh w12, w4, [x0]"
        "ldaxrb w11, [x0]"
        "stlxrb w12, w5, [x0]"
        "ldxr x11, [x0]"
        "stxr w12, xzr, [x0]"
        "ldr x11, [x0]"
        "add x9, x0, #16"
        "ldxp x11, x13, [x9]"
        "stxp w12, x2, x3, [x9]"
        "ldaxp w11, w13, [x9]"
        "stlxp w12, w4, w5, [x9]"
        "ldxp x11, x13, [x9]"
        "stlxp w12, xzr, x6, [x9]"
        "ldaxp x11, x13, [x9]"
        "stxp w12, x7, xzr, [x9]"
        "ldxp xzr, x13, [x9]"
        "stxp wzr, x2, x3, [x9]"
        "ldp x11, x13, [x9]";
    /// Exclusive stores that fail, nothing being reserved, and what they left read back.
    failures:
        "add x9, x0, #64"
        "add x10, x0, #8"
        "ldxr x11, [x9]"
        "clrex"
        "stxr w12, x2, [x0]"
        "stlxr w13, w3, [x10]"
        "ldr x11, [x0]"
        "ldr w11, [x0]"
        "ldr w11, [x0, #4]"
        "ldrh w11, [x0, #2]"
        "ldrb w11, [x0, #7]"
        "ldr w11, [x0, #8]"
        "ldrh w11, [x0, #10]"
        "ldrb w11, [x0, #9]"
        "ldrsb x11, [x0]"
        "ldrsw x11, [x0, #8]"
        "ldur w11, [x0, #6]"
        "ldur x11, [x0, #3]";
    /// Compare and swap, where what is there is what is compared and where it is not.
    swaps:
        "ldr x11, [x0]"
        "cas x11, x2, [x0]"
        "cas x3, x4, [x0]"
        "ldr w11, [x0]"
        "casal w11, w5, [x0]"
        "casa w6, w7, [x0]"
        "ldrh w11, [x0]"
        "cash w11, w2, [x0]"
        "ldrb w11, [x0]"
        "caslb w11, w3, [x0]"
        "ldr x11, [x0]"
        "casl x11, xzr, [x0]"
        "cas xzr, x4, [x0]"
        "ldp x12, x13, [x0, #16]"
        "add x9, x0, #16"
        "casp x12, x13, x4, x5, [x9]"
        "casp x12, x13, x6, x7, [x9]"
        "ldp w12, w13, [x9]"
        "caspal w12, w13, w2, w3, [x9]"
        "caspa w12, w13, w6, w7, [x9]"
        "swp x2, x11, [x0]"
        "swpal w3, w11, [x0]"
        "swpah w4, w11, [x0]"
        "swplb w5, w11, [x0]"
        "swp xzr, x11, [x0]"
        "swp x6, xzr, [x0]"
        "swp x7, x7, [x0]"
        "ldr x11, [x0]";
    /// Arithmetic on memory, keeping what was there or not.
    atomics:
        "ldadd x2, x11, [x0]"
        "ldaddal w3, w11, [x0]"
        "ldaddah w4, w11, [x0]"
        "ldaddlb w5, w11, [x0]"
        "ldclr x2, x11, [x0]"
        "ldeor w3, w11, [x0]"
        "ldset x4, x11, [x0]"
        "ldclrh w5, w11, [x0]"
        "ldeorb w6, w11, [x0]"
        "ldsetab w7, w11, [x0]"
        "ldsmax x2, x11, [x0]"
        "ldsmin w3, w11, [x0]"
        "ldumax x4, x11, [x0]"
        "ldumin w5, w11, [x0]"
        "ldsmaxh w6, w11, [x0]"
        "lduminb w7, w11, [x0]"
        "ldadd x2, x2, [x0]"
        "ldadd xzr, x11, [x0]"
        "ldadda x3, xzr, [x0]"
        "stadd x3, [x0]"
        "staddl w4, [x0]"
        "stclr x5, [x0]"
        "steor w6, [x0]"
        "stset x7, [x0]"
        "staddh w3, [x0]"
        "steorb w4, [x0]"
        "stsmax x3, [x0]"
        "stsmin w4, [x0]"
        "stumax x5, [x0]"
        "stumin w6, [x0]"
        "ldr x11, [x0]";
    /// Vector registers by the ordinary loads and stores.
    vectors:
        "ldp q0, q1, [x1, #64]"
        "ldp q2, q3, [x1, #96]"
        "str q0, [x0]"
        "str d1, [x0, #16]"
        "str s2, [x0, #24]"
        "str h3, [x0, #28]"
        "str b0, [x0, #30]"
        "stur q1, [x0, #33]"
        "stp q2, q3, [x0, #64]"
        "stp d0, d1, [x0, #96]"
        "stp s2, s3, [x0, #112]"
        "stp q0, q0, [x0, #128]"
        "stnp q1, q2, [x0, #160]"
        "add x9, x0, #192"
        "str q3, [x9], #16"
        "stp q0, q1, [x9, #16]!"
        "ldr q16, [x0]"
        "ldr d16, [x0, #16]"
        "ldr s16, [x0, #24]"
        "ldr h16, [x0, #28]"
        "ldr b16, [x0, #30]"
        "ldur q16, [x0, #33]"
        "ldp q16, q17, [x0, #64]"
        "ldp d16, d17, [x0, #96]"
        "ldp s16, s17, [x0, #112]"
        "ldnp q16, q17, [x0, #160]"
        "ldr q16, [x9], #16"
        "ldp q16, q17, [x9, #-16]!";
    /// Structures and lanes, stored.
    structures:
        "ldp q0, q1, [x1, #64]"
        "ldp q2, q3, [x1, #96]"
        "mov v31.16b, v3.16b"
        "st1 {{v0.16b}}, [x0]"
        "st1 {{v1.8b}}, [x0]"
        "st1 {{v0.4s, v1.4s}}, [x0]"
        "st1 {{v0.8h, v1.8h, v2.8h}}, [x0]"
        "st1 {{v0.2d, v1.2d, v2.2d, v3.2d}}, [x0]"
        "st1 {{v31.16b, v0.16b}}, [x0]"
        "st2 {{v31.4s, v0.4s}}, [x0]"
        "st4 {{v31.b, v0.b, v1.b, v2.b}}[11], [x0]"
        "st2 {{v0.8h, v1.8h}}, [x0]"
        "st3 {{v0.4s, v1.4s, v2.4s}}, [x0]"
        "st4 {{v0.8b, v1.8b, v2.8b, v3.8b}}, [x0]"
        "st1 {{v0.d}}[1], [x0]"
        "st1 {{v1.s}}[2], [x0]"
        "st1 {{v2.h}}[5], [x0]"
        "st1 {{v3.b}}[9], [x0]"
        "st2 {{v0.s, v1.s}}[1], [x0]"
        "st3 {{v0.h, v1.h, v2.h}}[3], [x0]"
        "st4 {{v0.b, v1.b, v2.b, v3.b}}[7], [x0]"
        "mov x9, x0"
        "mov x10, #24"
        "st1 {{v0.16b, v1.16b}}, [x9], #32"
        "st1 {{v2.d}}[0], [x9], x10"
        "ldr x11, [x0, #8]";
    /// And loaded.
    structures_back:
        "mov x9, x0"
        "ld1 {{v16.16b}}, [x0]"
        "ld1 {{v16.8b}}, [x0]"
        "ld1 {{v16.4s, v17.4s}}, [x0]"
        "ld1 {{v16.2d, v17.2d, v18.2d, v19.2d}}, [x0]"
        "ld2 {{v16.8h, v17.8h}}, [x0]"
        "ld3 {{v16.8b, v17.8b, v18.8b}}, [x0]"
        "ld4 {{v16.4s, v17.4s, v18.4s, v19.4s}}, [x0]"
        "ld1 {{v31.16b, v0.16b}}, [x0]"
        "ld2 {{v31.4s, v0.4s}}, [x0]"
        "ld1 {{v16.d}}[1], [x0]"
        "ld1 {{v16.b}}[3], [x0]"
        "ld2 {{v16.s, v17.s}}[2], [x0]"
        "ld3 {{v16.h, v17.h, v18.h}}[6], [x0]"
        "ld4 {{v31.b, v0.b, v1.b, v2.b}}[11], [x0]"
        "ld1r {{v16.4s}}, [x0]"
        "ld2r {{v16.16b, v17.16b}}, [x0]"
        "ld3r {{v16.2s, v17.2s, v18.2s}}, [x0]"
        "ld4r {{v16.8h, v17.8h, v18.8h, v19.8h}}, [x9], #8"
        "ld1 {{v16.16b, v17.16b}}, [x9], #32"
        "ld1 {{v16.h}}[1], [x9], #2"
        "ldr x9, [x9]";
    /// A whole block of zeros, over what the caller put there.
    block_zero:
        "add x9, x0, #64"
        "ldr x11, [x9, #8]"
        "dc zva, x9"
        "ldr x11, [x9, #8]"
        "add x9, x0, #137"
        "dc zva, x9"
        "ldr x11, [x0, #128]"
        "ldr x11, [x0, #56]";
    /// What moves values into, out of and between vector registers, and some arithmetic.
    vector_moves:
        "ldp q0, q1, [x1, #64]"
        "ldp q2, q3, [x1, #96]"
        "fmov d16, x2"
        "fmov x9, d16"
        "fmov v16.d[1], x3"
        "fmov x9, v16.d[1]"
        "fmov s17, w4"
        "fmov w9, s17"
        "fmov d17, d0"
        "fmov s18, s1"
        "mov v18.16b, v2.16b"
        "mov v18.8b, v3.8b"
        "mov v18.16b, v2.16b"
        "mov v18.d[1], v0.d[0]"
        "mov v18.s[2], w5"
        "mov v18.h[7], wzr"
        "umov w9, v18.b[3]"
        "mov x9, v18.d[1]"
        "smov x9, v18.h[2]"
        "smov w9, v18.b[1]"
        "dup v19.4s, w6"
        "dup v19.2d, v0.d[1]"
        "dup v19.8b, v1.b[13]"
        "mov d20, v1.d[1]"
        "movi v20.16b, #0"
        "movi v20.16b, #0"
        "movi d21, #0"
        "fmov d21, #1.0"
        "mvni v21.4s, #7"
        "cmp x2, x3"
        "fcsel d22, d0, d1, lo"
        "fcsel s22, s2, s3, hs"
        "csel x9, x2, x3, lo"
        "ucvtf d23, x4"
        "scvtf s24, w5"
        "fcvtzs x9, d23"
        "fcvt s25, d23"
        "fcvt d25, s24"
        "fadd d26, d23, d25"
        "fmadd d26, d23, d25, d26"
        "fneg d27, d26"
        "fsqrt d27, d23"
        "eor v28.16b, v0.16b, v1.16b"
        "add v28.4s, v28.4s, v2.4s"
        "ext v28.16b, v0.16b, v1.16b, #3"
        "cnt v29.8b, v28.8b"
        "uaddlv h29, v29.8b"
        "tbl v30.16b, {{v0.16b}}, v1.16b"
        "str q30, [x0]"
        "ldr x9, [x0]";
}

fn main() {
    let rounds = std::env::args().nth(1);
    let rounds: u32 = rounds.map_or(1_500, |count| count.parse().expect("a number of rounds"));
    let mut groups: Vec<Group> = vec![
        singles,
        pairs,
        exclusives,
        failures,
        vectors,
        structures,
        structures_back,
        block_zero,
        vector_moves,
    ];
    if is_aarch64_feature_detected!("lse") {
        groups.extend([swaps as Group, atomics]);
    }

    #[repr(align(64))]
    struct Block([u64; 64]);
    let (mut block, mut seeds) = (Block([0; 64]), [0; 16]);
    let mut random = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..rounds {
        for group in &groups {
            for word in block.0.iter_mut().chain(&mut seeds) {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                *word = random;
            }
            std::thread::yield_now();
            // SAFETY: they write within the block, read within the two, and keep to the registers
            // a function may change.
            unsafe { group(block.0.as_mut_ptr(), seeds.as_ptr()) };
        }
    }
    println!("{} groups, {rounds} times", groups.len());
}
