//! Rendering of results in the supported output formats.

use std::borrow::Cow;
use std::ffi::OsStr;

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

/// Bytes of a file name for `plain` output. Lossless on Unix, where names are
/// arbitrary bytes. On other platforms (e.g. Windows) a name that is not valid
/// Unicode, such as one with unpaired UTF-16 surrogates, is converted lossily
/// (invalid parts become U+FFFD).
pub fn name_bytes(name: &OsStr) -> Cow<'_, [u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Cow::Borrowed(name.as_bytes())
    }
    #[cfg(not(unix))]
    {
        match name.to_string_lossy() {
            Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
            Cow::Owned(s) => Cow::Owned(s.into_bytes()),
        }
    }
}

/// GNU coreutils checksum-file escaping: if the name contains a backslash,
/// newline or carriage return, those are written as `\\`, `\n`, `\r` and the
/// whole line is prefixed with a backslash (so `sha256sum -c` can parse it).
/// All other bytes, including non-UTF-8 ones, are kept verbatim.
/// Returns `(line_needs_backslash_prefix, escaped_name)`.
pub fn escape_name(raw: &[u8]) -> (bool, Cow<'_, [u8]>) {
    if !raw.iter().any(|b| matches!(b, b'\\' | b'\n' | b'\r')) {
        return (false, Cow::Borrowed(raw));
    }
    let mut out = Vec::with_capacity(raw.len() + 8);
    for &b in raw {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            _ => out.push(b),
        }
    }
    (true, Cow::Owned(out))
}

/// coreutils-style `<hex>  <file>`, or `<algo>:<hex>  <file>` for several
/// algorithms. The file name is written as raw bytes, escaped like GNU coreutils.
pub fn render_plain(out: &HashOutput, file: &OsStr) -> Vec<u8> {
    let raw = name_bytes(file);
    let (prefixed, name) = escape_name(&raw);
    let single = out.digests.len() == 1;
    let mut buf = Vec::new();
    for (algo, hex) in &out.digests {
        if prefixed {
            buf.push(b'\\');
        }
        if !single {
            buf.extend_from_slice(algo.name().as_bytes());
            buf.push(b':');
        }
        buf.extend_from_slice(hex.as_bytes());
        buf.extend_from_slice(b"  ");
        buf.extend_from_slice(&name);
        buf.push(b'\n');
    }
    buf
}

/// Serializes `(algo, hex)` pairs as a JSON object, preserving order.
pub(crate) struct OrderedHashes<'a>(pub(crate) &'a [(Algorithm, String)]);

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
    file: Cow<'a, str>,
    /// Hex of the raw file-name bytes; present only on Unix when the name is
    /// not valid UTF-8 (`file` is then a lossy rendering).
    #[serde(skip_serializing_if = "Option::is_none")]
    file_hex: Option<String>,
    size: u64,
    hashes: OrderedHashes<'a>,
}

/// Pretty-printed JSON: `{"file": ..., "size": ..., "hashes": {algo: hex, ...}}`.
/// On Unix, a non-UTF-8 file name additionally gets a lossless `"file_hex"` field.
pub fn render_json(out: &HashOutput, file: &OsStr) -> String {
    let report = JsonReport {
        file: file.to_string_lossy(),
        file_hex: raw_name_hex(file),
        size: out.size,
        hashes: OrderedHashes(&out.digests),
    };
    let mut s = serde_json::to_string_pretty(&report).expect("JSON serialization cannot fail");
    s.push('\n');
    s
}

/// Lossless hex of a non-UTF-8 file name. Only Unix exposes the raw bytes;
/// elsewhere `None` is returned rather than hex of a lossy conversion, which
/// would wrongly look exact.
fn raw_name_hex(file: &OsStr) -> Option<String> {
    if file.to_str().is_some() {
        return None;
    }
    #[cfg(unix)]
    {
        Some(hex::encode(name_bytes(file)))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Compact JSON without a file name: `{"size": ..., "hashes": {algo: hex, ...}}`.
pub fn render_json_digests(out: &HashOutput) -> String {
    #[derive(Serialize)]
    struct Report<'a> {
        size: u64,
        hashes: OrderedHashes<'a>,
    }
    serde_json::to_string(&Report {
        size: out.size,
        hashes: OrderedHashes(&out.digests),
    })
    .expect("JSON serialization cannot fail")
}

/// JSON array describing every algorithm (name, category, bits, flags).
pub fn render_algorithms_json() -> String {
    let list: Vec<serde_json::Value> = Algorithm::ALL
        .iter()
        .map(|a| {
            serde_json::json!({
                "name": a.name(),
                "description": a.description(),
                "category": a.category().title(),
                "bits": a.default_output_len() * 8,
                "xof": a.is_xof(),
                "deprecated": a.is_deprecated(),
            })
        })
        .collect();
    serde_json::to_string(&list).expect("JSON serialization cannot fail")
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
        assert_eq!(render_plain(&one, OsStr::new("f.txt")), b"aa  f.txt\n");
        assert_eq!(
            render_plain(&sample(), OsStr::new("f.txt")),
            b"sha256:aa  f.txt\nstreebog512:bb  f.txt\n"
        );
    }

    #[test]
    fn plain_escapes_like_gnu_coreutils() {
        assert_eq!(
            escape_name(b"plain name"),
            (false, Cow::Borrowed(&b"plain name"[..]))
        );
        assert_eq!(escape_name(b"a\nb").1.as_ref(), b"a\\nb");
        assert_eq!(escape_name(b"c\\d").1.as_ref(), b"c\\\\d");
        assert_eq!(escape_name(b"e\rf").1.as_ref(), b"e\\rf");

        let mut one = sample();
        one.digests.truncate(1);
        assert_eq!(render_plain(&one, OsStr::new("a\nb")), b"\\aa  a\\nb\n");
        assert_eq!(
            render_plain(&sample(), OsStr::new("x\\y")),
            b"\\sha256:aa  x\\\\y\n\\streebog512:bb  x\\\\y\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_names_are_preserved() {
        use std::os::unix::ffi::OsStrExt;
        let mut one = sample();
        one.digests.truncate(1);
        let ff = OsStr::from_bytes(b"\xff");
        let fe = OsStr::from_bytes(b"\xfe");
        assert_eq!(render_plain(&one, ff), b"aa  \xff\n");

        let a: serde_json::Value = serde_json::from_str(&render_json(&one, ff)).unwrap();
        let b: serde_json::Value = serde_json::from_str(&render_json(&one, fe)).unwrap();
        assert_eq!(a["file_hex"], "ff");
        assert_eq!(b["file_hex"], "fe");
        assert_ne!(a, b);

        let utf8: serde_json::Value =
            serde_json::from_str(&render_json(&one, OsStr::new("f.txt"))).unwrap();
        assert!(utf8.get("file_hex").is_none());
    }

    #[test]
    fn json_preserves_order() {
        let v = render_json(&sample(), OsStr::new("f.txt"));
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
