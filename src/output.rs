//! Rendering of results in the supported output formats.

use serde::Serialize;
use serde::ser::SerializeMap;

use crate::algorithm::{Algorithm, Category};
use crate::hasher::HashOutput;

/// `ALGO  HEX_DIGEST` lines with the algorithm column padded to equal width.
pub fn render_text(out: &HashOutput) -> String {
    let width = out
        .digests
        .iter()
        .map(|(a, _)| a.name().len())
        .max()
        .unwrap_or(0);
    out.digests
        .iter()
        .map(|(a, hex)| format!("{:<width$}  {hex}\n", a.name()))
        .collect()
}

/// coreutils-style `<hex>  <file>`, or `<algo>:<hex>  <file>` for several algorithms.
pub fn render_plain(out: &HashOutput, file: &str) -> String {
    if let [(_, hex)] = out.digests.as_slice() {
        return format!("{hex}  {file}\n");
    }
    out.digests
        .iter()
        .map(|(a, hex)| format!("{}:{hex}  {file}\n", a.name()))
        .collect()
}

/// Serializes `(algo, hex)` pairs as a JSON object, preserving order.
struct OrderedHashes<'a>(&'a [(Algorithm, String)]);

impl Serialize for OrderedHashes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (algo, hex) in self.0 {
            map.serialize_entry(algo.name(), hex)?;
        }
        map.end()
    }
}

#[derive(Serialize)]
struct JsonReport<'a> {
    file: &'a str,
    size: u64,
    hashes: OrderedHashes<'a>,
}

/// Pretty-printed JSON: `{"file": ..., "size": ..., "hashes": {algo: hex, ...}}`.
pub fn render_json(out: &HashOutput, file: &str) -> String {
    let report = JsonReport {
        file,
        size: out.size,
        hashes: OrderedHashes(&out.digests),
    };
    let mut s = serde_json::to_string_pretty(&report).expect("JSON serialization cannot fail");
    s.push('\n');
    s
}

/// Text for `--list`.
pub fn render_list() -> String {
    let mut s =
        String::from("Supported algorithms (use with -a/--algo; 'all' selects every one):\n");
    for cat in Category::ALL {
        s.push_str(&format!("\n{}\n", cat.title()));
        for algo in Algorithm::ALL.into_iter().filter(|a| a.category() == cat) {
            let bits = algo.default_output_len() * 8;
            let mut line = format!(
                "  {:<12} {:>4}-bit  {}",
                algo.name(),
                bits,
                algo.description()
            );
            if algo.is_xof() {
                line.push_str(" [XOF: --xof-len]");
            }
            if algo.is_deprecated() {
                line.push_str(" [DEPRECATED - legacy only]");
            }
            s.push_str(line.trim_end());
            s.push('\n');
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HashOutput {
        HashOutput {
            size: 3,
            digests: vec![
                (Algorithm::Sha256, "aa".into()),
                (Algorithm::Streebog512, "bb".into()),
            ],
        }
    }

    #[test]
    fn text_is_aligned() {
        assert_eq!(render_text(&sample()), "sha256       aa\nstreebog512  bb\n");
    }

    #[test]
    fn plain_single_and_multi() {
        let mut one = sample();
        one.digests.truncate(1);
        assert_eq!(render_plain(&one, "f.txt"), "aa  f.txt\n");
        assert_eq!(
            render_plain(&sample(), "f.txt"),
            "sha256:aa  f.txt\nstreebog512:bb  f.txt\n"
        );
    }

    #[test]
    fn json_preserves_order() {
        let v = render_json(&sample(), "f.txt");
        assert!(v.find("sha256").unwrap() < v.find("streebog512").unwrap());
        let parsed: serde_json::Value = serde_json::from_str(&v).unwrap();
        assert_eq!(parsed["size"], 3);
        assert_eq!(parsed["hashes"]["streebog512"], "bb");
    }

    #[test]
    fn list_marks_deprecated() {
        let l = render_list();
        for a in Algorithm::ALL {
            assert!(l.contains(a.name()));
        }
        assert!(
            l.lines()
                .any(|x| x.contains("md5") && x.contains("[DEPRECATED - legacy only]"))
        );
        assert!(
            l.lines()
                .any(|x| x.contains("sha1 ") && x.contains("[DEPRECATED - legacy only]"))
        );
        assert!(l.contains("Ascon-Hash256 (NIST SP 800-232"));
    }
}
