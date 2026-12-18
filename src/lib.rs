//! Multi-algorithm streaming cryptographic file hashing.

pub mod algorithm;
pub mod app;
pub mod cli;
pub mod hasher;
pub mod lsh;
pub mod output;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

#[cfg(test)]
mod test_vectors;
