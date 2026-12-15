//! SHA-256 acceleration for large, already captured buffers. No user pointers
//! or page faults are allowed inside the bounded register loan.
use super::context::FxSaveArea;
use core::arch::x86_64::{__cpuid, __cpuid_count};

// SHA-256 round constants, in processing order.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const SWAP: [u8; 16] = [3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12];

fn supported() -> bool {
    __cpuid(0).eax >= 7
        && __cpuid(1).ecx & (1 << 9) != 0 // SSSE3
        && __cpuid_count(7, 0).ebx & (1 << 29) != 0 // SHA
}

fn update(state: &mut [u32; 8], blocks: &[[u8; 64]]) -> Option<()> {
    if blocks.is_empty() {
        return Some(());
    }
    crate::arch::interrupts::without_interrupts(|| {
        // Check again on each chunk, on the CPU that will run it. A thread
        // migrated to an unsupported core restarts with the portable digest.
        if !supported() {
            return None;
        }
        let mut saved = FxSaveArea::initial();
        saved.save_current();
        // SAFETY: x86_64 has SSE2. SSSE3 and SHA were checked above. All
        // input and output ranges are disjoint kernel buffers. The loop
        // consumes one full block at a time and never reads a partial block.
        unsafe {
            core::arch::asm!(
                include_str!("sha256_blocks.s"),
                data = inout(reg) blocks.as_ptr() => _,
                count = inout(reg) blocks.len() => _,
                state = in(reg) state.as_mut_ptr(),
                keys = in(reg) K.as_ptr(),
                swap = in(reg) SWAP.as_ptr(),
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _,
                options(nostack),
            );
        }
        saved.restore_current();
        Some(())
    })
}

pub(crate) fn digest(input: &[u8]) -> Option<[u8; 32]> {
    let bits = (input.len() as u64).checked_mul(8)?;
    // Low to high lanes for SHA256RNDS2: F E B A and H G D C.
    let mut state = [
        0x9b05688c, 0x510e527f, 0xbb67ae85, 0x6a09e667, 0x5be0cd19, 0x1f83d9ab, 0xa54ff53a,
        0x3c6ef372,
    ];
    let (blocks, tail) = input.as_chunks::<64>();
    // Restore the caller's state and interrupt policy at least every 64 KiB.
    for chunk in blocks.chunks(1024) {
        update(&mut state, chunk)?;
    }
    let mut padding = [[0u8; 64]; 2];
    padding[0][..tail.len()].copy_from_slice(tail);
    padding[0][tail.len()] = 0x80;
    let last = usize::from(tail.len() >= 56);
    padding[last][56..].copy_from_slice(&bits.to_be_bytes());
    update(&mut state, &padding[..=last])?;
    let mut output = [0u8; 32];
    for (word, i) in output.chunks_exact_mut(4).zip([3, 2, 7, 6, 1, 0, 5, 4]) {
        word.copy_from_slice(&state[i].to_be_bytes());
    }
    Some(output)
}
