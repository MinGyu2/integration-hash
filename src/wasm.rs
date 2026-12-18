//! WebAssembly bindings (`wasm32` only), built with `wasm-pack`.
//!
//! Results are returned as JSON strings so that JavaScript can `JSON.parse`
//! them; algorithm order is preserved.
//!
//! ```js
//! import init, { MultiHasher, hash, algorithms } from "./pkg/integration_hash.js";
//! await init();
//! const h = new MultiHasher("sha256,lsh256", undefined);
//! for await (const chunk of file.stream()) h.update(chunk);
//! const { size, hashes } = JSON.parse(h.finalize());
//! ```

use wasm_bindgen::prelude::*;

use crate::algorithm::{self, Algorithm};
use crate::cli::xof_len_from_f64;
use crate::hasher;
use crate::output;

fn parse_args(
    algos: &str,
    xof_len: Option<f64>,
) -> Result<(Vec<Algorithm>, Option<usize>), JsError> {
    let list = algorithm::parse_list(algos).map_err(|e| JsError::new(&e.to_string()))?;
    // Taken as f64 (a JS number) and validated before converting, so that
    // fractional or out-of-range values are rejected instead of truncated.
    let xof = xof_len
        .map(|n| xof_len_from_f64(n).map_err(|e| JsError::new(&format!("xof_len {e}"))))
        .transpose()?;
    Ok((list, xof))
}

/// Streaming hasher: feed chunks with `update`, then call `finalize` once.
#[wasm_bindgen]
pub struct MultiHasher {
    inner: hasher::MultiHasher,
}

#[wasm_bindgen]
impl MultiHasher {
    /// `algos`: comma-separated names, `"all"`, or `""` for all.
    /// `xof_len`: optional output length in bytes for shake128/shake256/blake3.
    #[wasm_bindgen(constructor)]
    pub fn new(algos: &str, xof_len: Option<f64>) -> Result<MultiHasher, JsError> {
        let (list, xof) = parse_args(algos, xof_len)?;
        Ok(MultiHasher {
            inner: hasher::MultiHasher::new(&list, xof),
        })
    }

    /// Absorbs the next chunk of input.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Returns `{"size": n, "hashes": {algo: hex, ...}}` as a JSON string.
    /// Consumes the hasher.
    pub fn finalize(self) -> String {
        output::render_json_digests(&self.inner.finalize())
    }
}

/// One-shot hashing of an in-memory buffer; same JSON as `MultiHasher.finalize`.
#[wasm_bindgen]
pub fn hash(algos: &str, data: &[u8], xof_len: Option<f64>) -> Result<String, JsError> {
    let mut h = MultiHasher::new(algos, xof_len)?;
    h.update(data);
    Ok(h.finalize())
}

/// JSON array of supported algorithms with their metadata.
#[wasm_bindgen]
pub fn algorithms() -> String {
    output::render_algorithms_json()
}
