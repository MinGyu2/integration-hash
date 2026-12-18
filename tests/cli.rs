//! End-to-end tests driving the compiled binary.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const MD5_ABC: &str = "900150983cd24fb0d6963f7d28e17f72";
const SHAKE128_ABC_16: &str = "5881092dd818bf5cf8a3ddb793fbcba7";
const LSH256_ABC: &str = "5fbf365daea5446a7053c52b57404d77a07a5f48a1f7c1963a0898ba1b714741";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_integration-hash"))
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("failed to run binary")
}

fn run_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn binary");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn temp_file(dir: &tempfile::TempDir, name: &str, contents: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn list_groups_and_marks_deprecated() {
    let o = run(&["--list"]);
    assert!(o.status.success());
    let out = stdout(&o);
    for name in [
        "sha256",
        "sha512",
        "sha3-256",
        "sha3-512",
        "shake128",
        "shake256",
        "blake2b",
        "blake2s",
        "blake3",
        "lsh256",
        "lsh512",
        "sm3",
        "streebog256",
        "streebog512",
        "ascon-hash",
        "md5",
        "sha1",
    ] {
        assert!(out.contains(name), "--list is missing {name}");
    }
    for legacy in ["md5 ", "sha1 "] {
        let line = out
            .lines()
            .find(|l| l.trim_start().starts_with(legacy))
            .unwrap();
        assert!(line.contains("[DEPRECATED - legacy only]"), "{line}");
    }
    assert!(out.contains("Ascon-Hash256 (NIST SP 800-232"));
}

#[test]
fn default_hashes_all_algorithms() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    let o = run(&[s(&f)]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert_eq!(out.lines().count(), 17);
    assert!(
        out.lines()
            .any(|l| l.starts_with("sha256 ") && l.ends_with(SHA256_ABC))
    );
    assert!(
        out.lines()
            .any(|l| l.starts_with("lsh256 ") && l.ends_with(LSH256_ABC))
    );

    // Explicit "all" gives identical output; columns are aligned.
    let o2 = run(&["--algo", "all", s(&f)]);
    assert_eq!(stdout(&o2), out);
    let col = out.lines().next().unwrap().rfind(' ').unwrap();
    assert!(out.lines().all(|l| l.rfind(' ').unwrap() == col));
}

#[test]
fn single_algorithm_text() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    let o = run(&["-a", "sha256", s(&f)]);
    assert!(o.status.success());
    assert_eq!(stdout(&o), format!("sha256  {SHA256_ABC}\n"));
}

#[test]
fn comma_separated_and_repeated_algorithms_keep_order() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    let o = run(&["-a", "md5,sha256", "--algo", "lsh256", "-a", "md5", s(&f)]);
    assert!(o.status.success());
    let algos: Vec<String> = stdout(&o)
        .lines()
        .map(|l| l.split_whitespace().next().unwrap().to_string())
        .collect();
    assert_eq!(algos, ["md5", "sha256", "lsh256"]);
}

#[test]
fn plain_format_single_and_multi() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    let o = run(&["-a", "sha256", "-f", "plain", s(&f)]);
    assert_eq!(stdout(&o), format!("{SHA256_ABC}  {}\n", s(&f)));

    let o = run(&["-a", "sha256,md5", "--format", "plain", s(&f)]);
    assert_eq!(
        stdout(&o),
        format!("sha256:{SHA256_ABC}  {0}\nmd5:{MD5_ABC}  {0}\n", s(&f))
    );
}

#[test]
fn json_format() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    let o = run(&["--format", "json", s(&f)]);
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["file"], s(&f));
    assert_eq!(v["size"], 3);
    let hashes = v["hashes"].as_object().unwrap();
    assert_eq!(hashes.len(), 17);
    assert_eq!(hashes["sha256"], SHA256_ABC);
    assert_eq!(hashes["md5"], MD5_ABC);
}

#[test]
fn xof_len_overrides_xof_algorithms_only() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    let o = run(&[
        "-a",
        "shake128,blake3,sha256",
        "--xof-len",
        "16",
        "-f",
        "json",
        s(&f),
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["hashes"]["shake128"], SHAKE128_ABC_16);
    assert_eq!(v["hashes"]["blake3"], "6437b3ac38465133ffb63b75273a8db5");
    assert_eq!(v["hashes"]["sha256"], SHA256_ABC);
}

#[test]
fn invalid_xof_len_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    for bad in ["0", "-1", "abc", "1000000"] {
        let o = run(&["-a", "shake256", &format!("--xof-len={bad}"), s(&f)]);
        assert_eq!(o.status.code(), Some(2), "--xof-len {bad}");
        assert!(stderr(&o).contains("--xof-len"), "{}", stderr(&o));
    }
}

#[test]
fn stdin_dash_matches_file() {
    let data: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "big.bin", &data);
    let from_file = run(&["-f", "json", s(&f)]);
    let from_stdin = run_stdin(&["-f", "json", "-"], &data);
    assert!(from_stdin.status.success(), "{}", stderr(&from_stdin));
    let a: serde_json::Value = serde_json::from_str(&stdout(&from_file)).unwrap();
    let b: serde_json::Value = serde_json::from_str(&stdout(&from_stdin)).unwrap();
    assert_eq!(b["file"], "-");
    assert_eq!(b["size"], 700_000);
    assert_eq!(a["hashes"], b["hashes"]);

    let o = run_stdin(&["-a", "sha256", "-f", "plain", "-"], b"abc");
    assert_eq!(stdout(&o), format!("{SHA256_ABC}  -\n"));
}

#[test]
fn verify_match_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    let o = run(&[
        "-a",
        "sha256",
        "--verify",
        &SHA256_ABC.to_uppercase(),
        s(&f),
    ]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "OK\n");

    let o = run_stdin(&["-a", "lsh256", "--verify", LSH256_ABC, "-"], b"abc");
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "OK\n");

    let o = run(&[
        "-a",
        "shake128",
        "--xof-len",
        "16",
        "--verify",
        SHAKE128_ABC_16,
        s(&f),
    ]);
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn verify_mismatch_exits_one() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abcd");
    let o = run(&["-a", "sha256", "--verify", SHA256_ABC, s(&f)]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(stdout(&o), "MISMATCH\n");
    assert!(stderr(&o).contains("expected"));
}

#[test]
fn verify_requires_single_explicit_algorithm_and_hex() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "abc.txt", b"abc");
    for args in [
        vec!["--verify", SHA256_ABC],
        vec!["-a", "all", "--verify", SHA256_ABC],
        vec!["-a", "sha256,md5", "--verify", SHA256_ABC],
        vec!["-a", "sha256", "--verify", "xyz"],
        vec!["-a", "sha256", "--verify", "abc"],
    ] {
        let mut full = args.clone();
        full.push(s(&f));
        let o = run(&full);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(stderr(&o).contains("--verify"), "{}", stderr(&o));
    }
}

#[test]
fn missing_file_is_a_graceful_error() {
    let o = run(&["/nonexistent/definitely-missing.bin"]);
    assert_eq!(o.status.code(), Some(2));
    let err = stderr(&o);
    assert!(
        err.contains("cannot open") && err.contains("definitely-missing.bin"),
        "{err}"
    );
    assert!(!err.contains("panicked"));
}

#[test]
fn directory_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let o = run(&[s(dir.path())]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("is a directory"));
}

#[cfg(unix)]
#[test]
fn permission_denied_is_a_graceful_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "secret.bin", b"abc");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&f).is_ok() {
        return; // running with privileges that bypass file modes (e.g. root)
    }
    let o = run(&[s(&f)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("Permission denied"), "{}", stderr(&o));
}

#[test]
fn invalid_algorithm_is_rejected() {
    let o = run(&["-a", "sha256,whirlpool", "Cargo.toml"]);
    assert_eq!(o.status.code(), Some(2));
    let err = stderr(&o);
    assert!(err.contains("unknown algorithm 'whirlpool'"), "{err}");
}

#[test]
fn missing_file_argument_is_a_usage_error() {
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("<FILE>"));
}

#[test]
fn empty_file_all_algorithms() {
    let dir = tempfile::tempdir().unwrap();
    let f = temp_file(&dir, "empty", b"");
    let o = run(&["-f", "json", s(&f)]);
    assert!(o.status.success());
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["size"], 0);
    assert_eq!(
        v["hashes"]["sha256"],
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        v["hashes"]["ascon-hash"],
        "0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2"
    );
}
