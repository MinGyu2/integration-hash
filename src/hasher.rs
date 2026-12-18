//! Unified streaming hasher abstraction and the single-pass hashing pipeline.

use std::io::{self, Read};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;

use sha2::Digest;
use shake::{ExtendableOutput, Update};

use crate::algorithm::Algorithm;
use crate::lsh::{Lsh256, Lsh512};

/// Read buffer size for streaming input.
pub const CHUNK_SIZE: usize = 256 * 1024;
/// Chunks buffered per worker when hashing with several algorithms.
const QUEUE_DEPTH: usize = 4;

/// Common interface implemented by every algorithm.
pub trait StreamHasher: Send {
    /// Absorbs the next piece of input.
    fn update(&mut self, data: &[u8]);
    /// Consumes the hasher and returns the raw digest.
    fn finalize_bytes(self: Box<Self>) -> Vec<u8>;
    /// Consumes the hasher and returns the lowercase hex digest.
    fn finalize_hex(self: Box<Self>) -> String {
        hex::encode(self.finalize_bytes())
    }
}

/// Fixed-output RustCrypto hashers.
struct DigestHasher<D>(D);

impl<D: Digest + Send> StreamHasher for DigestHasher<D> {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }
    fn finalize_bytes(self: Box<Self>) -> Vec<u8> {
        self.0.finalize().to_vec()
    }
}

/// Extendable-output (SHAKE) hashers with a configurable output length.
struct XofHasher<X> {
    inner: X,
    len: usize,
}

impl<X: Update + ExtendableOutput + Send> StreamHasher for XofHasher<X> {
    fn update(&mut self, data: &[u8]) {
        Update::update(&mut self.inner, data);
    }
    fn finalize_bytes(self: Box<Self>) -> Vec<u8> {
        let mut out = vec![0u8; self.len];
        self.inner.finalize_xof_into(&mut out);
        out
    }
}

/// BLAKE3 in hash mode, with an extendable output length.
struct Blake3Hasher {
    inner: blake3::Hasher,
    len: usize,
}

impl StreamHasher for Blake3Hasher {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
    fn finalize_bytes(self: Box<Self>) -> Vec<u8> {
        let mut out = vec![0u8; self.len];
        self.inner.finalize_xof().fill(&mut out);
        out
    }
}

impl StreamHasher for Lsh256 {
    fn update(&mut self, data: &[u8]) {
        Lsh256::update(self, data);
    }
    fn finalize_bytes(self: Box<Self>) -> Vec<u8> {
        Lsh256::finalize(*self)
    }
}

impl StreamHasher for Lsh512 {
    fn update(&mut self, data: &[u8]) {
        Lsh512::update(self, data);
    }
    fn finalize_bytes(self: Box<Self>) -> Vec<u8> {
        Lsh512::finalize(*self)
    }
}

/// Creates a fresh hasher. `xof_len` (bytes) applies only to XOF algorithms
/// (`shake128`, `shake256`, `blake3`); it must be validated (non-zero) by the caller.
pub fn new_hasher(algo: Algorithm, xof_len: Option<usize>) -> Box<dyn StreamHasher> {
    let len = algo.output_len(xof_len);
    match algo {
        Algorithm::Sha256 => Box::new(DigestHasher(sha2::Sha256::new())),
        Algorithm::Sha512 => Box::new(DigestHasher(sha2::Sha512::new())),
        Algorithm::Sha3_256 => Box::new(DigestHasher(sha3::Sha3_256::new())),
        Algorithm::Sha3_512 => Box::new(DigestHasher(sha3::Sha3_512::new())),
        Algorithm::Shake128 => Box::new(XofHasher {
            inner: shake::Shake128::default(),
            len,
        }),
        Algorithm::Shake256 => Box::new(XofHasher {
            inner: shake::Shake256::default(),
            len,
        }),
        Algorithm::Blake2b => Box::new(DigestHasher(blake2::Blake2b512::new())),
        Algorithm::Blake2s => Box::new(DigestHasher(blake2::Blake2s256::new())),
        Algorithm::Blake3 => Box::new(Blake3Hasher {
            inner: blake3::Hasher::new(),
            len,
        }),
        Algorithm::Lsh256 => Box::new(Lsh256::new()),
        Algorithm::Lsh512 => Box::new(Lsh512::new()),
        Algorithm::Sm3 => Box::new(DigestHasher(sm3::Sm3::new())),
        Algorithm::Streebog256 => Box::new(DigestHasher(streebog::Streebog256::new())),
        Algorithm::Streebog512 => Box::new(DigestHasher(streebog::Streebog512::new())),
        Algorithm::AsconHash => Box::new(DigestHasher(ascon_hash::AsconHash256::new())),
        Algorithm::Md5 => Box::new(DigestHasher(md5::Md5::new())),
        Algorithm::Sha1 => Box::new(DigestHasher(sha1::Sha1::new())),
    }
}

/// Result of hashing one input stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashOutput {
    /// Total number of bytes read.
    pub size: u64,
    /// Lowercase hex digests, in the same order as the requested algorithms.
    pub digests: Vec<(Algorithm, String)>,
}

fn read_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Hashes `reader` with every algorithm in `algos` in a single pass over the
/// input, reading fixed-size chunks (never the whole input at once).
///
/// With more than one algorithm, each hasher runs on its own worker thread and
/// receives shared, read-only chunks through a bounded queue, so memory stays
/// bounded (about `(QUEUE_DEPTH + 2) * CHUNK_SIZE`) regardless of input size.
pub fn hash_reader<R: Read>(
    mut reader: R,
    algos: &[Algorithm],
    xof_len: Option<usize>,
) -> io::Result<HashOutput> {
    let mut size = 0u64;

    if algos.len() <= 1 {
        let mut hashers: Vec<Box<dyn StreamHasher>> =
            algos.iter().map(|&a| new_hasher(a, xof_len)).collect();
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let n = read_chunk(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            size += n as u64;
            hashers.iter_mut().for_each(|h| h.update(&buf[..n]));
        }
        let digests = algos
            .iter()
            .copied()
            .zip(hashers.into_iter().map(|h| h.finalize_hex()))
            .collect();
        return Ok(HashOutput { size, digests });
    }

    thread::scope(|scope| {
        let mut senders = Vec::with_capacity(algos.len());
        let mut workers = Vec::with_capacity(algos.len());
        for &algo in algos {
            let (tx, rx) = mpsc::sync_channel::<Arc<[u8]>>(QUEUE_DEPTH);
            let mut hasher = new_hasher(algo, xof_len);
            senders.push(tx);
            workers.push(scope.spawn(move || {
                for chunk in rx {
                    hasher.update(&chunk);
                }
                hasher.finalize_hex()
            }));
        }

        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            // On a read error, returning drops `senders`, which lets every
            // worker drain its queue and exit before the scope joins them.
            let n = read_chunk(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            size += n as u64;
            let chunk: Arc<[u8]> = Arc::from(&buf[..n]);
            for tx in &senders {
                // A send only fails if the worker panicked; that panic is
                // re-raised when it is joined below.
                if tx.send(Arc::clone(&chunk)).is_err() {
                    break;
                }
            }
        }
        drop(senders);

        let digests = algos
            .iter()
            .copied()
            .zip(workers)
            .map(|(algo, w)| {
                let hex = w
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                (algo, hex)
            })
            .collect();
        Ok(HashOutput { size, digests })
    })
}

/// Push-style hasher for several algorithms at once, for callers that receive
/// input in chunks themselves (e.g. the WebAssembly bindings). Single-threaded.
pub struct MultiHasher {
    hashers: Vec<(Algorithm, Box<dyn StreamHasher>)>,
    size: u64,
}

impl MultiHasher {
    /// `xof_len` must already be validated (non-zero).
    pub fn new(algos: &[Algorithm], xof_len: Option<usize>) -> Self {
        Self {
            hashers: algos.iter().map(|&a| (a, new_hasher(a, xof_len))).collect(),
            size: 0,
        }
    }

    /// Feeds the next chunk to every hasher.
    pub fn update(&mut self, data: &[u8]) {
        self.size += data.len() as u64;
        for (_, h) in &mut self.hashers {
            h.update(data);
        }
    }

    /// Finishes all hashers, in the order they were requested.
    pub fn finalize(self) -> HashOutput {
        HashOutput {
            size: self.size,
            digests: self
                .hashers
                .into_iter()
                .map(|(a, h)| (a, h.finalize_hex()))
                .collect(),
        }
    }
}

/// Convenience helper: hashes an in-memory buffer with one algorithm.
pub fn digest_hex(algo: Algorithm, xof_len: Option<usize>, data: &[u8]) -> String {
    let mut h = new_hasher(algo, xof_len);
    h.update(data);
    h.finalize_hex()
}
