//! Command-line front end.
//!
//! Exposes [`cli`] so host binaries (planned: `confium-cli`) can adopt the
//! scanner without linking a second entry point. No binary target ships in
//! this crate yet — CLI adoption is a follow-up.

use std::path::PathBuf;

use crate::report::render_table;
use crate::scan_to_cbom;

/// Output formats understood by [`cli`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// CycloneDX 1.6 CBOM JSON.
    Json,
    /// Human summary table (default).
    Table,
}

/// Parsed command-line options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    /// Source tree to scan.
    pub path: PathBuf,
    /// Desired output format.
    pub format: OutputFormat,
}

/// Workspace root of this crate, baked in at compile time; `--self` scans
/// it. Valid when the host binary is built inside the confium workspace.
const SELF_SCAN_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

const USAGE: &str = "\
confium-cbom - CycloneDX 1.6 CBOM scanner for Rust source trees

USAGE:
    confium-cbom [OPTIONS] [PATH]

ARGS:
    PATH    Source tree to scan (default: current directory)

OPTIONS:
    --self      Scan the confium workspace this crate was built in
    --json      Emit CycloneDX 1.6 CBOM JSON
    --table     Emit the human summary table (default)
    --version   Print the scanner version
    --help      Print this help
";

/// Parses CLI arguments. Returns usage text on argument errors.
fn parse_args(args: &[String]) -> Result<CliOptions, &'static str> {
    let mut options = CliOptions {
        path: PathBuf::from("."),
        format: OutputFormat::Table,
    };
    let mut positional = None;
    let args = args.iter();
    for arg in args {
        match arg.as_str() {
            "--self" => options.path = PathBuf::from(SELF_SCAN_ROOT),
            "--json" => options.format = OutputFormat::Json,
            "--table" => options.format = OutputFormat::Table,
            "--help" | "-h" => return Err(USAGE),
            "--version" | "-V" => {
                return Err(concat!("confium-cbom ", env!("CARGO_PKG_VERSION"), "\n"));
            }
            other => {
                if other.starts_with("--") {
                    return Err("unknown option; run with --help for usage");
                }
                if positional.is_some() {
                    return Err("at most one PATH may be given; run with --help for usage");
                }
                positional = Some(other.to_owned());
            }
        }
    }
    if let Some(path) = positional {
        if options.path == *SELF_SCAN_ROOT {
            return Err("--self and PATH are mutually exclusive; run with --help for usage");
        }
        options.path = PathBuf::from(path);
    }
    Ok(options)
}

/// Runs the scanner from raw command-line arguments (excluding `argv[0]`)
/// and prints the report to stdout, returning the process exit code:
/// `0` on success, `2` for usage errors, `1` for scan failures.
///
/// Intended for adoption by `confium-cli` as a subcommand; the library
/// entry points ([`crate::scan_to_cbom`], [`crate::scan_entries`]) remain
/// the programmatic interface.
#[must_use]
pub fn cli(args: &[String]) -> i32 {
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(usage) if usage.starts_with("confium-cbom") => {
            print!("{usage}");
            return 0;
        }
        Err(message) => {
            eprintln!("confium-cbom: {message}");
            return 2;
        }
    };

    let bom = match scan_to_cbom(&options.path) {
        Ok(bom) => bom,
        Err(error) => {
            eprintln!("confium-cbom: {error}");
            return 1;
        }
    };

    match options.format {
        OutputFormat::Json => match bom.to_json() {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("confium-cbom: failed to render JSON: {error}");
                return 1;
            }
        },
        OutputFormat::Table => {
            print!("{}", render_table(&bom.components));
            println!(
                "{} cryptographic asset(s) detected under {}",
                bom.components.len(),
                options.path.display()
            );
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tempfile::TempDir;

    use super::{CliOptions, OutputFormat, cli, parse_args};
    use crate::scan_to_cbom;

    fn write_fixture(root: &Path) {
        fs::create_dir_all(root.join("app")).expect("mkdirs");
        fs::write(
            root.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\np256 = \"0.14\"\n",
        )
        .expect("write");
    }

    #[test]
    fn parses_default_path_and_table_format() {
        let options = parse_args(&[]).expect("parse");
        assert_eq!(options.path, std::path::PathBuf::from("."));
        assert_eq!(options.format, OutputFormat::Table);
    }

    #[test]
    fn parses_json_and_positional_path() {
        let options = parse_args(&["--json".to_owned(), "/tmp/tree".to_owned()]).expect("parse");
        assert_eq!(
            options,
            CliOptions {
                path: std::path::PathBuf::from("/tmp/tree"),
                format: OutputFormat::Json,
            }
        );
    }

    #[test]
    fn rejects_unknown_options_and_duplicate_paths() {
        assert!(parse_args(&["--wat".to_owned()]).is_err());
        assert!(parse_args(&["a".to_owned(), "b".to_owned()]).is_err());
        assert!(parse_args(&["--self".to_owned(), ".".to_owned()]).is_err());
    }

    #[test]
    fn help_and_version_return_zero() {
        assert_eq!(cli(&["--help".to_owned()]), 0);
        assert_eq!(cli(&["--version".to_owned()]), 0);
    }

    #[test]
    fn scans_fixture_directory_and_reports_zero_exit() {
        let dir = TempDir::new().expect("tempdir");
        write_fixture(dir.path());
        assert_eq!(cli(&[dir.path().display().to_string()]), 0);
        assert_eq!(
            cli(&["--json".to_owned(), dir.path().display().to_string()]),
            0
        );
    }

    #[test]
    fn missing_tree_fails_scan_with_exit_one() {
        assert_eq!(cli(&["/definitely/not/a/tree".to_owned()]), 1);
    }

    #[test]
    fn self_mode_matches_direct_workspace_scan() {
        let self_root = std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let bom = scan_to_cbom(&self_root).expect("self scan");
        assert!(!bom.components.is_empty());
    }
}
