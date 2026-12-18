//! Registry of supported algorithms and their metadata.

use std::fmt;
use std::str::FromStr;

/// Algorithm families, used for grouping in `--list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Sha2,
    Sha3,
    Blake2,
    Blake3,
    National,
    Legacy,
}

impl Category {
    pub const ALL: [Category; 6] = [
        Category::Sha2,
        Category::Sha3,
        Category::Blake2,
        Category::Blake3,
        Category::National,
        Category::Legacy,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Category::Sha2 => "SHA-2 (FIPS 180-4)",
            Category::Sha3 => "SHA-3 / Keccak (FIPS 202)",
            Category::Blake2 => "BLAKE2 (RFC 7693)",
            Category::Blake3 => "BLAKE3",
            Category::National => "National & Lightweight Standards",
            Category::Legacy => "Legacy / Deprecated",
        }
    }
}

/// Every supported hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Sha256,
    Sha512,
    Sha3_256,
    Sha3_512,
    Shake128,
    Shake256,
    Blake2b,
    Blake2s,
    Blake3,
    Lsh256,
    Lsh512,
    Sm3,
    Streebog256,
    Streebog512,
    AsconHash,
    Md5,
    Sha1,
}

impl Algorithm {
    /// All algorithms, in canonical (output) order.
    pub const ALL: [Algorithm; 17] = [
        Algorithm::Sha256,
        Algorithm::Sha512,
        Algorithm::Sha3_256,
        Algorithm::Sha3_512,
        Algorithm::Shake128,
        Algorithm::Shake256,
        Algorithm::Blake2b,
        Algorithm::Blake2s,
        Algorithm::Blake3,
        Algorithm::Lsh256,
        Algorithm::Lsh512,
        Algorithm::Sm3,
        Algorithm::Streebog256,
        Algorithm::Streebog512,
        Algorithm::AsconHash,
        Algorithm::Md5,
        Algorithm::Sha1,
    ];

    /// Canonical CLI name.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha512 => "sha512",
            Algorithm::Sha3_256 => "sha3-256",
            Algorithm::Sha3_512 => "sha3-512",
            Algorithm::Shake128 => "shake128",
            Algorithm::Shake256 => "shake256",
            Algorithm::Blake2b => "blake2b",
            Algorithm::Blake2s => "blake2s",
            Algorithm::Blake3 => "blake3",
            Algorithm::Lsh256 => "lsh256",
            Algorithm::Lsh512 => "lsh512",
            Algorithm::Sm3 => "sm3",
            Algorithm::Streebog256 => "streebog256",
            Algorithm::Streebog512 => "streebog512",
            Algorithm::AsconHash => "ascon-hash",
            Algorithm::Md5 => "md5",
            Algorithm::Sha1 => "sha1",
        }
    }

    /// Human-readable description shown by `--list`.
    pub fn description(self) -> &'static str {
        match self {
            Algorithm::Sha256 => "SHA-256",
            Algorithm::Sha512 => "SHA-512",
            Algorithm::Sha3_256 => "SHA3-256",
            Algorithm::Sha3_512 => "SHA3-512",
            Algorithm::Shake128 => "SHAKE128 extendable-output function",
            Algorithm::Shake256 => "SHAKE256 extendable-output function",
            Algorithm::Blake2b => "BLAKE2b-512",
            Algorithm::Blake2s => "BLAKE2s-256",
            Algorithm::Blake3 => "BLAKE3 (hash mode, extendable output)",
            Algorithm::Lsh256 => "KISA LSH-256-256 (KS X 3262), pure-Rust implementation",
            Algorithm::Lsh512 => "KISA LSH-512-512 (KS X 3262), pure-Rust implementation",
            Algorithm::Sm3 => "China OSCCA SM3 (GB/T 32905-2016)",
            Algorithm::Streebog256 => "Russia GOST R 34.11-2012 Streebog-256 (RFC 6986)",
            Algorithm::Streebog512 => "Russia GOST R 34.11-2012 Streebog-512 (RFC 6986)",
            Algorithm::AsconHash => {
                "Ascon-Hash256 (NIST SP 800-232 final; NOT the pre-standard Ascon-Hash v1.2)"
            }
            Algorithm::Md5 => "MD5 (RFC 1321)",
            Algorithm::Sha1 => "SHA-1 (FIPS 180-4)",
        }
    }

    pub fn category(self) -> Category {
        match self {
            Algorithm::Sha256 | Algorithm::Sha512 => Category::Sha2,
            Algorithm::Sha3_256
            | Algorithm::Sha3_512
            | Algorithm::Shake128
            | Algorithm::Shake256 => Category::Sha3,
            Algorithm::Blake2b | Algorithm::Blake2s => Category::Blake2,
            Algorithm::Blake3 => Category::Blake3,
            Algorithm::Lsh256
            | Algorithm::Lsh512
            | Algorithm::Sm3
            | Algorithm::Streebog256
            | Algorithm::Streebog512
            | Algorithm::AsconHash => Category::National,
            Algorithm::Md5 | Algorithm::Sha1 => Category::Legacy,
        }
    }

    /// Whether the output length can be changed with `--xof-len`.
    pub fn is_xof(self) -> bool {
        matches!(
            self,
            Algorithm::Shake128 | Algorithm::Shake256 | Algorithm::Blake3
        )
    }

    /// Cryptographically broken; offered only for verifying legacy checksums.
    pub fn is_deprecated(self) -> bool {
        matches!(self, Algorithm::Md5 | Algorithm::Sha1)
    }

    /// Default digest length in bytes.
    pub fn default_output_len(self) -> usize {
        match self {
            Algorithm::Md5 => 16,
            Algorithm::Sha1 => 20,
            Algorithm::Sha512
            | Algorithm::Sha3_512
            | Algorithm::Shake256
            | Algorithm::Blake2b
            | Algorithm::Lsh512
            | Algorithm::Streebog512 => 64,
            _ => 32,
        }
    }

    /// Effective digest length given an optional `--xof-len` override.
    pub fn output_len(self, xof_len: Option<usize>) -> usize {
        match xof_len {
            Some(n) if self.is_xof() => n,
            _ => self.default_output_len(),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Error for unknown algorithm names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownAlgorithm(pub String);

impl fmt::Display for UnknownAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = Algorithm::ALL.iter().map(|a| a.name()).collect();
        write!(
            f,
            "unknown algorithm '{}' (expected 'all' or one of: {})",
            self.0,
            names.join(", ")
        )
    }
}

impl std::error::Error for UnknownAlgorithm {}

impl FromStr for Algorithm {
    type Err = UnknownAlgorithm;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace('_', "-");
        let found = Algorithm::ALL.into_iter().find(|a| a.name() == norm);
        found
            .or(match norm.as_str() {
                // A few common spellings.
                "sha-256" => Some(Algorithm::Sha256),
                "sha-512" => Some(Algorithm::Sha512),
                "sha3256" => Some(Algorithm::Sha3_256),
                "sha3512" => Some(Algorithm::Sha3_512),
                "blake2b512" | "blake2b-512" => Some(Algorithm::Blake2b),
                "blake2s256" | "blake2s-256" => Some(Algorithm::Blake2s),
                "lsh-256" | "lsh256-256" | "lsh-256-256" => Some(Algorithm::Lsh256),
                "lsh-512" | "lsh512-512" | "lsh-512-512" => Some(Algorithm::Lsh512),
                "streebog-256" | "gost256" => Some(Algorithm::Streebog256),
                "streebog-512" | "gost512" => Some(Algorithm::Streebog512),
                "ascon" | "ascon-hash256" | "asconhash256" => Some(Algorithm::AsconHash),
                "md-5" => Some(Algorithm::Md5),
                "sha-1" => Some(Algorithm::Sha1),
                _ => None,
            })
            .ok_or_else(|| UnknownAlgorithm(s.to_string()))
    }
}

/// One `--algo` value: either `all` or a single algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgoSelection {
    All,
    One(Algorithm),
}

impl FromStr for AlgoSelection {
    type Err = UnknownAlgorithm;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().eq_ignore_ascii_case("all") {
            Ok(AlgoSelection::All)
        } else {
            s.parse().map(AlgoSelection::One)
        }
    }
}

/// Expands selections into a de-duplicated list, preserving first-seen order.
/// An empty selection means `all`.
pub fn resolve(selections: &[AlgoSelection]) -> Vec<Algorithm> {
    let mut out: Vec<Algorithm> = Vec::new();
    let mut push = |a: Algorithm| {
        if !out.contains(&a) {
            out.push(a);
        }
    };
    if selections.is_empty() {
        Algorithm::ALL.into_iter().for_each(&mut push);
    }
    for sel in selections {
        match sel {
            AlgoSelection::All => Algorithm::ALL.into_iter().for_each(&mut push),
            AlgoSelection::One(a) => push(*a),
        }
    }
    out
}

/// Parses a comma-separated selection such as `"sha256,md5"` or `"all"`.
/// An empty or blank string selects every algorithm.
pub fn parse_list(spec: &str) -> Result<Vec<Algorithm>, UnknownAlgorithm> {
    let selections = spec
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(str::parse)
        .collect::<Result<Vec<AlgoSelection>, _>>()?;
    Ok(resolve(&selections))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_list_handles_commas_all_and_blank() {
        assert_eq!(parse_list("").unwrap().len(), 17);
        assert_eq!(parse_list(" all ").unwrap().len(), 17);
        assert_eq!(
            parse_list("md5, SHA256,,md5").unwrap(),
            vec![Algorithm::Md5, Algorithm::Sha256]
        );
        assert!(parse_list("sha256,nope").is_err());
    }

    #[test]
    fn names_round_trip() {
        for a in Algorithm::ALL {
            assert_eq!(a.name().parse::<Algorithm>().unwrap(), a);
            assert_eq!(a.name().to_uppercase().parse::<Algorithm>().unwrap(), a);
        }
    }

    #[test]
    fn unknown_name_is_rejected() {
        let err = "sha384".parse::<Algorithm>().unwrap_err();
        assert!(err.to_string().contains("unknown algorithm 'sha384'"));
    }

    #[test]
    fn resolve_dedups_and_expands_all() {
        use AlgoSelection::*;
        assert_eq!(resolve(&[]).len(), 17);
        assert_eq!(resolve(&[All, One(Algorithm::Md5)]).len(), 17);
        assert_eq!(
            resolve(&[
                One(Algorithm::Md5),
                One(Algorithm::Sha256),
                One(Algorithm::Md5)
            ]),
            vec![Algorithm::Md5, Algorithm::Sha256]
        );
    }
}
