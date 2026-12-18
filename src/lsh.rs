//! Pure-Rust implementation of the KISA LSH hash family (KS X 3262):
//! **LSH-256-256** and **LSH-512-512**.
//!
//! Implemented directly from the specification (word size, step counts,
//! rotation amounts, word permutation, message expansion, step constants and
//! initialization vectors). Verified against the KISA known-answer vectors
//! shipped in `tests/data/lsh{256,512}_kat.txt`.
//!
//! Structure (for word type `W`, 32-bit for LSH-256 and 64-bit for LSH-512):
//! * chaining value: 16 words; message block: 32 words (little-endian),
//! * `Ns` step functions (26 / 28), each = message add, mix, word permutation,
//! * final message add with the last expanded sub-message,
//! * output: `h[l] = cv[l] ^ cv[l + 8]`, serialized little-endian.

/// Word permutation sigma: `new[l] = old[SIGMA[l]]`.
const SIGMA: [usize; 16] = [6, 4, 5, 7, 12, 15, 14, 13, 2, 0, 1, 3, 8, 11, 10, 9];
/// Message expansion permutation tau: `M_j[l] = M_{j-1}[l] + M_{j-2}[TAU[l]]`.
const TAU: [usize; 16] = [3, 2, 0, 1, 7, 4, 5, 6, 11, 10, 8, 9, 15, 12, 13, 14];

macro_rules! lsh_variant {
    (
        $(#[$meta:meta])*
        $name:ident,
        word = $w:ty,
        steps = $ns:expr,
        alpha = ($ae:expr, $ao:expr),
        beta = ($be:expr, $bo:expr),
        gamma = $gamma:expr,
        sc0 = $sc0:expr,
        iv = $iv:expr,
        out_len = $out:expr $(,)?
    ) => {
        $(#[$meta])*
        #[derive(Clone)]
        pub struct $name {
            cv: [$w; 16],
            buf: [u8; Self::BLOCK_LEN],
            buf_len: usize,
        }

        impl $name {
            const WORD_BYTES: usize = core::mem::size_of::<$w>();
            /// Message block length in bytes (32 words).
            pub const BLOCK_LEN: usize = 32 * Self::WORD_BYTES;
            /// Digest length in bytes.
            pub const OUTPUT_LEN: usize = $out;
            const NS: usize = $ns;
            const GAMMA: [u32; 8] = $gamma;
            const IV: [$w; 16] = $iv;
            /// Step constants: `SC_0` given; `SC_j[l] = SC_{j-1}[l] + (SC_{j-1}[l] <<< 8)`.
            const SC: [[$w; 8]; $ns] = {
                let mut sc = [[0 as $w; 8]; $ns];
                sc[0] = $sc0;
                let mut j = 1;
                while j < $ns {
                    let mut l = 0;
                    while l < 8 {
                        let p = sc[j - 1][l];
                        sc[j][l] = p.wrapping_add(p.rotate_left(8));
                        l += 1;
                    }
                    j += 1;
                }
                sc
            };

            /// Creates a fresh hasher state.
            pub fn new() -> Self {
                Self {
                    cv: Self::IV,
                    buf: [0u8; Self::BLOCK_LEN],
                    buf_len: 0,
                }
            }

            /// Absorbs `data` into the state.
            pub fn update(&mut self, mut data: &[u8]) {
                if self.buf_len > 0 {
                    let take = (Self::BLOCK_LEN - self.buf_len).min(data.len());
                    self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                    self.buf_len += take;
                    data = &data[take..];
                    if self.buf_len < Self::BLOCK_LEN {
                        return;
                    }
                    let block = self.buf;
                    Self::compress(&mut self.cv, &block);
                    self.buf_len = 0;
                }
                let mut blocks = data.chunks_exact(Self::BLOCK_LEN);
                for block in &mut blocks {
                    Self::compress(&mut self.cv, block);
                }
                let rest = blocks.remainder();
                self.buf[..rest.len()].copy_from_slice(rest);
                self.buf_len = rest.len();
            }

            /// Pads, processes the final block and returns the digest.
            pub fn finalize(mut self) -> Vec<u8> {
                // Padding: a single 1 bit (0x80) followed by zeros up to a full
                // block. Full blocks are compressed eagerly in `update`, so there
                // is always room for at least the 0x80 byte here.
                let n = self.buf_len;
                self.buf[n] = 0x80;
                self.buf[n + 1..].fill(0);
                let block = self.buf;
                Self::compress(&mut self.cv, &block);

                let mut out = Vec::with_capacity(8 * Self::WORD_BYTES);
                for l in 0..8 {
                    out.extend_from_slice(&(self.cv[l] ^ self.cv[l + 8]).to_le_bytes());
                }
                out.truncate(Self::OUTPUT_LEN);
                out
            }

            /// One-shot convenience function.
            pub fn digest(data: &[u8]) -> Vec<u8> {
                let mut h = Self::new();
                h.update(data);
                h.finalize()
            }

            fn load_words(bytes: &[u8]) -> [$w; 16] {
                let mut m = [0 as $w; 16];
                for (word, chunk) in m.iter_mut().zip(bytes.chunks_exact(Self::WORD_BYTES)) {
                    *word = <$w>::from_le_bytes(chunk.try_into().expect("word-sized chunk"));
                }
                m
            }

            fn compress(cv: &mut [$w; 16], block: &[u8]) {
                debug_assert_eq!(block.len(), Self::BLOCK_LEN);
                let half = 16 * Self::WORD_BYTES;
                // M_{j-2} and M_{j-1}; initially M_0 and M_1.
                let mut m_prev2 = Self::load_words(&block[..half]);
                let mut m_prev1 = Self::load_words(&block[half..]);

                for j in 0..Self::NS {
                    let m_j = match j {
                        0 => m_prev2,
                        1 => m_prev1,
                        _ => {
                            let mut m = [0 as $w; 16];
                            for l in 0..16 {
                                m[l] = m_prev1[l].wrapping_add(m_prev2[TAU[l]]);
                            }
                            m_prev2 = m_prev1;
                            m_prev1 = m;
                            m
                        }
                    };
                    let (alpha, beta) = if j % 2 == 0 { ($ae, $be) } else { ($ao, $bo) };
                    Self::step(cv, &m_j, &Self::SC[j], alpha, beta);
                }

                // Final message addition with M_{Ns}.
                for l in 0..16 {
                    cv[l] ^= m_prev1[l].wrapping_add(m_prev2[TAU[l]]);
                }
            }

            #[inline(always)]
            fn step(cv: &mut [$w; 16], m: &[$w; 16], sc: &[$w; 8], alpha: u32, beta: u32) {
                // Message addition.
                let mut t = [0 as $w; 16];
                for l in 0..16 {
                    t[l] = cv[l] ^ m[l];
                }
                // Mix.
                for l in 0..8 {
                    let mut x = t[l];
                    let mut y = t[l + 8];
                    x = x.wrapping_add(y).rotate_left(alpha) ^ sc[l];
                    y = x.wrapping_add(y).rotate_left(beta);
                    x = x.wrapping_add(y);
                    y = y.rotate_left(Self::GAMMA[l]);
                    t[l] = x;
                    t[l + 8] = y;
                }
                // Word permutation.
                for l in 0..16 {
                    cv[l] = t[SIGMA[l]];
                }
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

lsh_variant! {
    /// KISA LSH-256-256 (KS X 3262): 32-bit words, 26 steps, 256-bit digest.
    Lsh256,
    word = u32,
    steps = 26,
    alpha = (29, 5),
    beta = (1, 17),
    gamma = [0, 8, 16, 24, 24, 16, 8, 0],
    sc0 = [
        0x917caf90, 0x6c1b10a2, 0x6f352943, 0xcf778243,
        0x2ceb7472, 0x29e96ff2, 0x8a9ba428, 0x2eeb2642,
    ],
    iv = [
        0x46a10f1f, 0xfddce486, 0xb41443a8, 0x198e6b9d,
        0x3304388d, 0xb0f5a3c7, 0xb36061c4, 0x7adbd553,
        0x105d5378, 0x2f74de54, 0x5c2f2d95, 0xf2553fbe,
        0x8051357a, 0x138668c8, 0x47aa4484, 0xe01afb41,
    ],
    out_len = 32,
}

lsh_variant! {
    /// KISA LSH-512-512 (KS X 3262): 64-bit words, 28 steps, 512-bit digest.
    Lsh512,
    word = u64,
    steps = 28,
    alpha = (23, 7),
    beta = (59, 3),
    gamma = [0, 16, 32, 48, 8, 24, 40, 56],
    sc0 = [
        0x97884283c938982a, 0xba1fca93533e2355, 0xc519a2e87aeb1c03, 0x9a0fc95462af17b1,
        0xfc3dda8ab019a82b, 0x02825d079a895407, 0x79f2d0a7ee06a6f7, 0xd76d15eed9fdf5fe,
    ],
    iv = [
        0xadd50f3c7f07094e, 0xe3f3cee8f9418a4f, 0xb527ecde5b3d0ae9, 0x2ef6dec68076f501,
        0x8cb994cae5aca216, 0xfbb9eae4bba48cc7, 0x650a526174725fea, 0x1f9a61a73f8d8085,
        0xb6607378173b539b, 0x1bc99853b0c0b9ed, 0xdf727fc19b182d47, 0xdbef360cf893a457,
        0x4981f5e570147e80, 0xd00c4490ca7d3e30, 0x5d73940c0e4ae1ec, 0x894085e2edb2d819,
    ],
    out_len = 64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_kat(data: &str, digest: fn(&[u8]) -> Vec<u8>) -> usize {
        let mut count = 0;
        for line in data
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (msg, expected) = line.split_once(' ').expect("malformed KAT line");
            let msg = match msg {
                "-" => Vec::new(),
                m if m.starts_with("zeros:") => vec![0u8; m[6..].parse().unwrap()],
                m => hex::decode(m).unwrap(),
            };
            assert_eq!(
                hex::encode(digest(&msg)),
                expected,
                "KAT failed for {} byte message",
                msg.len()
            );
            count += 1;
        }
        count
    }

    #[test]
    fn lsh256_kisa_kat() {
        let n = run_kat(include_str!("../tests/data/lsh256_kat.txt"), Lsh256::digest);
        assert_eq!(n, 147);
    }

    #[test]
    fn lsh512_kisa_kat() {
        let n = run_kat(include_str!("../tests/data/lsh512_kat.txt"), Lsh512::digest);
        assert_eq!(n, 147);
    }

    #[test]
    fn step_constants_match_spec_table() {
        // Second rows of the published step-constant tables.
        assert_eq!(
            Lsh256::SC[1],
            [
                0x0e2c4021, 0x872bb30e, 0xa45e6cb2, 0x46f9c612, 0x185fe69e, 0x1359621b, 0x263fccb2,
                0x1a116870
            ]
        );
        assert_eq!(Lsh256::SC[25][7], 0x823c9ce1);
        assert_eq!(Lsh512::SC[1][0], 0x1fcac64d01d0c2c1);
        assert_eq!(Lsh512::SC[2][0], 0xea91134ed29383e0);
    }

    #[test]
    fn incremental_matches_one_shot_across_block_boundaries() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for split in [0, 1, 63, 127, 128, 129, 255, 256, 257, 999, 1000] {
            let mut a = Lsh256::new();
            a.update(&data[..split]);
            a.update(&data[split..]);
            assert_eq!(a.finalize(), Lsh256::digest(&data));
            let mut b = Lsh512::new();
            b.update(&data[..split]);
            b.update(&data[split..]);
            assert_eq!(b.finalize(), Lsh512::digest(&data));
        }
        // Byte-at-a-time.
        let mut a = Lsh512::new();
        data.iter().for_each(|b| a.update(core::slice::from_ref(b)));
        assert_eq!(a.finalize(), Lsh512::digest(&data));
    }
}
