//! Top-level command execution.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

use crate::algorithm::{self, AlgoSelection, Algorithm};
use crate::cli::{Cli, Format};
use crate::hasher::{HashOutput, hash_reader};
use crate::output;

/// Exit code for a `--verify` mismatch.
pub const EXIT_MISMATCH: u8 = 1;
/// Exit code for runtime errors (I/O, invalid arguments).
pub const EXIT_ERROR: u8 = 2;

/// Runs the CLI and returns the process exit code.
pub fn run(cli: Cli) -> Result<ExitCode> {
    if cli.list {
        write_stdout(output::render_list().as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }

    let path = cli.file.as_deref().context("missing <FILE> argument")?;
    let algos = algorithm::resolve(&cli.algo);

    let expected = match &cli.verify {
        Some(hex) => Some(verification_target(&cli.algo, &algos, cli.xof_len, hex)?),
        None => None,
    };

    if cli.xof_len.is_some() && !algos.iter().any(|a| a.is_xof()) {
        eprintln!(
            "integration-hash: warning: --xof-len only affects shake128, shake256 and blake3; ignored"
        );
    }

    let (display_name, result) = hash_path(path, &algos, cli.xof_len)?;

    if let Some(expected) = expected {
        let (algo, computed) = &result.digests[0];
        return if computed.eq_ignore_ascii_case(&expected) {
            write_stdout(b"OK\n")?;
            Ok(ExitCode::SUCCESS)
        } else {
            write_stdout(b"MISMATCH\n")?;
            eprintln!("{algo} expected: {expected}");
            eprintln!("{algo} computed: {computed}");
            Ok(ExitCode::from(EXIT_MISMATCH))
        };
    }

    let rendered = match cli.format {
        Format::Text => output::render_text(&result).into_bytes(),
        Format::Plain => output::render_plain(&result, &display_name),
        Format::Json => output::render_json(&result, &display_name).into_bytes(),
    };
    write_stdout(&rendered)?;
    Ok(ExitCode::SUCCESS)
}

/// Validates `--verify` before any input is read: exactly one explicitly
/// selected algorithm, and a hex string of exactly that algorithm's digest
/// length (honouring `--xof-len`). Returns the normalized (lowercase) digest.
fn verification_target(
    selections: &[AlgoSelection],
    algos: &[Algorithm],
    xof_len: Option<usize>,
    expected: &str,
) -> Result<String> {
    let explicit_single = algos.len() == 1 && !selections.contains(&AlgoSelection::All);
    if !explicit_single {
        bail!("--verify requires exactly one algorithm, selected with -a <ALGO>");
    }
    let normalized = expected.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || !normalized.len().is_multiple_of(2)
        || !normalized.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("--verify value '{expected}' is not a valid hex digest");
    }
    let algo = algos[0];
    let want_bytes = algo.output_len(xof_len);
    if normalized.len() != want_bytes * 2 {
        let hint = if algo.is_xof() {
            " (adjust with --xof-len)"
        } else {
            ""
        };
        bail!(
            "--verify value has {} hex digits, but {algo} produces {} ({want_bytes} bytes){hint}",
            normalized.len(),
            want_bytes * 2
        );
    }
    Ok(normalized)
}

/// Opens `path` (or stdin for `-`) and hashes it. Returns the file name as
/// given (raw, possibly non-UTF-8) and the result.
fn hash_path(
    path: &Path,
    algos: &[Algorithm],
    xof_len: Option<usize>,
) -> Result<(OsString, HashOutput)> {
    if path.as_os_str() == "-" {
        let result = hash_reader(io::stdin().lock(), algos, xof_len)
            .context("failed to read standard input")?;
        return Ok((OsString::from("-"), result));
    }

    // Lossy rendering is used only in error messages.
    let name = path.display().to_string();
    let file = File::open(path).with_context(|| format!("cannot open '{name}'"))?;
    let meta = file
        .metadata()
        .with_context(|| format!("cannot stat '{name}'"))?;
    if meta.is_dir() {
        bail!("'{name}' is a directory");
    }
    let result =
        hash_reader(file, algos, xof_len).with_context(|| format!("failed to read '{name}'"))?;
    Ok((path.as_os_str().to_owned(), result))
}

/// Writes to stdout, treating a closed pipe (e.g. `| head`) as success.
fn write_stdout(bytes: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other.context("failed to write to standard output"),
    }
}
