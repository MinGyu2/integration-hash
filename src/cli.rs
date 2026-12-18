//! Command-line interface definition (clap derive).

use std::path::PathBuf;

use clap::{ArgAction, Parser, ValueEnum};

use crate::algorithm::AlgoSelection;

/// Largest accepted `--xof-len`, in bytes.
pub const MAX_XOF_LEN: usize = 65_536;

/// Output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Aligned `ALGO  HEX_DIGEST` table.
    Text,
    /// JSON object with file name, size in bytes and an algorithm-to-hex map.
    Json,
    /// `<hex>  <file>` (one algorithm) or `<algo>:<hex>  <file>` (several).
    Plain,
}

/// Streaming multi-algorithm cryptographic file hasher.
///
/// Computes SHA-2, SHA-3/SHAKE, BLAKE2, BLAKE3, KISA LSH, SM3, Streebog,
/// Ascon-Hash256 and legacy MD5/SHA-1 digests in a single pass over the input.
#[derive(Debug, Parser)]
#[command(name = "integration-hash", version, about, long_about = None)]
pub struct Cli {
    /// File to hash; use '-' to read standard input.
    #[arg(value_name = "FILE", required_unless_present = "list")]
    pub file: Option<PathBuf>,

    /// Algorithm(s) to compute: comma-separated and/or repeatable [default: all].
    #[arg(
        short = 'a',
        long = "algo",
        value_name = "ALGO",
        value_delimiter = ',',
        action = ArgAction::Append
    )]
    pub algo: Vec<AlgoSelection>,

    /// List supported algorithms grouped by category, then exit.
    #[arg(long, conflicts_with_all = ["file", "algo", "xof_len", "format", "verify"])]
    pub list: bool,

    /// Output length in bytes for XOF algorithms (shake128, shake256, blake3).
    #[arg(long, value_name = "BYTES", value_parser = parse_xof_len)]
    pub xof_len: Option<usize>,

    /// Output format.
    #[arg(short = 'f', long, value_enum, default_value_t = Format::Text)]
    pub format: Format,

    /// Compare the digest of a single algorithm (-a) against EXPECTED_HEX
    /// (case-insensitive); prints OK / MISMATCH and exits 0 / 1.
    #[arg(long, value_name = "EXPECTED_HEX")]
    pub verify: Option<String>,
}

fn parse_xof_len(s: &str) -> Result<usize, String> {
    let n: usize = s
        .trim()
        .parse()
        .map_err(|_| format!("'{s}' is not a valid byte count"))?;
    validate_xof_len(n)
}

/// Validates an XOF length that arrives as a floating-point number (e.g. a
/// JavaScript `number`): it must be finite, integral and in `1..=MAX_XOF_LEN`.
/// Checked before any integer conversion, so `1.5` or `2^32 + 1` cannot be
/// truncated or wrapped into a valid-looking length.
pub fn xof_len_from_f64(n: f64) -> Result<usize, String> {
    if !n.is_finite() || n.fract() != 0.0 {
        return Err(format!("must be an integer number of bytes (got {n})"));
    }
    if n < 1.0 {
        return Err("must be at least 1 byte".to_string());
    }
    if n > MAX_XOF_LEN as f64 {
        return Err(format!("must be at most {MAX_XOF_LEN} bytes"));
    }
    validate_xof_len(n as usize)
}

/// Checks an XOF output length (bytes): must be in `1..=MAX_XOF_LEN`.
pub fn validate_xof_len(n: usize) -> Result<usize, String> {
    if n == 0 {
        return Err("must be at least 1 byte".to_string());
    }
    if n > MAX_XOF_LEN {
        return Err(format!("must be at most {MAX_XOF_LEN} bytes"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn xof_len_bounds() {
        assert!(parse_xof_len("0").is_err());
        assert!(parse_xof_len("abc").is_err());
        assert!(parse_xof_len("65537").is_err());
        assert_eq!(parse_xof_len("1"), Ok(1));
        assert_eq!(parse_xof_len("65536"), Ok(65_536));
    }

    #[test]
    fn xof_len_from_f64_rejects_non_integers_and_out_of_range() {
        for bad in [
            0.0,
            -1.0,
            1.5,
            65_536.5,
            65_537.0,
            4_294_967_297.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert!(xof_len_from_f64(bad).is_err(), "{bad} must be rejected");
        }
        assert_eq!(xof_len_from_f64(1.0), Ok(1));
        assert_eq!(xof_len_from_f64(16.0), Ok(16));
        assert!(xof_len_from_f64(-0.0).is_err());
        assert_eq!(xof_len_from_f64(65_536.0), Ok(65_536));
    }
}
