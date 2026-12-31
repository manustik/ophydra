//! Streaming, runtime-only credential inputs for opt-in live runs (ADR 0014).
//!
//! Files are read lazily with bounded line and deduplication buffers. The full
//! Cartesian product is never materialized in memory, and credential values are
//! never included in error messages or debug output.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::hash::Hash;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use ophydra_core::credentials::{
    Credential, CredentialCursor, CredentialSource, CredentialSourceError,
};
use ophydra_core::models::ExecutionMode;

use crate::cli::PairFormat;

const MAX_CREDENTIAL_LINE_BYTES: usize = 4096;
const MAX_DEDUP_ENTRIES: usize = 4096;
const MAX_STDIN_PASSWORD_BYTES: usize = 4096;

/// CLI credential flags passed to [`load`].
pub(crate) struct CredentialOptions<'a> {
    pub(crate) user: Option<&'a str>,
    pub(crate) user_file: Option<&'a Path>,
    pub(crate) password_file: Option<&'a Path>,
    pub(crate) password_stdin: bool,
    pub(crate) pair_file: Option<&'a Path>,
    pub(crate) pair_format: PairFormat,
    pub(crate) deduplicate: bool,
    pub(crate) continue_after_found: bool,
    pub(crate) show_credentials: bool,
}

/// Validates credential flags and builds a lazy runtime credential source.
///
/// Returns `Ok(None)` when no credential input is supplied so the engine can
/// report `CredentialRequired` for live adapters.
pub(crate) fn load(
    mode: ExecutionMode,
    options: &CredentialOptions<'_>,
) -> anyhow::Result<Option<Arc<dyn CredentialSource>>> {
    let any_credential_option = options.user.is_some()
        || options.user_file.is_some()
        || options.password_file.is_some()
        || options.password_stdin
        || options.pair_file.is_some()
        || options.deduplicate
        || options.continue_after_found
        || options.show_credentials;
    if mode != ExecutionMode::Network {
        if any_credential_option {
            bail!("credential options are only valid in network mode");
        }
        return Ok(None);
    }

    if let Some(pair_file) = options.pair_file {
        if options.user.is_some()
            || options.user_file.is_some()
            || options.password_file.is_some()
            || options.password_stdin
        {
            bail!(
                "--pair-file cannot be combined with --user, --user-file, --password-file or --password-stdin"
            );
        }
        return Ok(Some(Arc::new(CliCredentialSource::Pairs {
            path: pair_file.to_path_buf(),
            format: options.pair_format,
            deduplicate: options.deduplicate,
        })));
    }

    let has_user_source = options.user.is_some() || options.user_file.is_some();
    let has_password_source = options.password_file.is_some() || options.password_stdin;
    if !has_user_source && !has_password_source {
        if options.deduplicate || options.continue_after_found || options.show_credentials {
            bail!(
                "credential modifier options require --user/--user-file with --password-file/--password-stdin, or --pair-file"
            );
        }
        return Ok(None);
    }
    if !has_user_source || !has_password_source {
        bail!("--user/--user-file and --password-file/--password-stdin must be provided together");
    }
    if options.user.is_some() && options.user_file.is_some() {
        bail!("--user and --user-file cannot be combined");
    }
    if options.password_file.is_some() && options.password_stdin {
        bail!("--password-file and --password-stdin cannot be combined");
    }

    if options.password_stdin {
        let Some(user) = options.user else {
            bail!("--password-stdin requires --user; it cannot be combined with --user-file");
        };
        validate_username(user).map_err(|message| anyhow::anyhow!("invalid --user: {message}"))?;
        let password = read_single_password_from_stdin()?;
        return Ok(Some(Arc::new(CliCredentialSource::Single(
            Credential::new(user, password),
        ))));
    }

    let users = if let Some(user) = options.user {
        validate_username(user).map_err(|message| anyhow::anyhow!("invalid --user: {message}"))?;
        UserSourceSpec::Single(user.to_owned())
    } else {
        let Some(path) = options.user_file else {
            bail!(
                "--user/--user-file and --password-file/--password-stdin must be provided together"
            );
        };
        UserSourceSpec::File(path.to_path_buf())
    };
    let Some(password_file) = options.password_file else {
        bail!("--user/--user-file and --password-file/--password-stdin must be provided together");
    };
    Ok(Some(Arc::new(CliCredentialSource::Cartesian {
        users,
        password_file: password_file.to_path_buf(),
        deduplicate: options.deduplicate,
    })))
}

fn read_single_password_from_stdin() -> anyhow::Result<String> {
    let mut raw = String::new();
    std::io::stdin()
        .take(MAX_STDIN_PASSWORD_BYTES as u64 + 1)
        .read_to_string(&mut raw)
        .context("cannot read password from stdin")?;
    if raw.len() > MAX_STDIN_PASSWORD_BYTES {
        bail!("password from stdin exceeds {MAX_STDIN_PASSWORD_BYTES} bytes");
    }
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let password = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    if password.is_empty() {
        bail!("password from stdin is empty");
    }
    if password.contains(['\r', '\n']) {
        bail!("password from stdin must be a single line");
    }
    validate_password(password)
        .map_err(|message| anyhow::anyhow!("password from stdin: {message}"))?;
    Ok(password.to_owned())
}

#[derive(Debug)]
enum UserSourceSpec {
    Single(String),
    File(PathBuf),
}

enum CliCredentialSource {
    Single(Credential),
    Cartesian {
        users: UserSourceSpec,
        password_file: PathBuf,
        deduplicate: bool,
    },
    Pairs {
        path: PathBuf,
        format: PairFormat,
        deduplicate: bool,
    },
}

impl fmt::Debug for CliCredentialSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single(_) => f.write_str("CliCredentialSource::Single([REDACTED])"),
            Self::Cartesian { .. } => f.write_str("CliCredentialSource::Cartesian([REDACTED])"),
            Self::Pairs { .. } => f.write_str("CliCredentialSource::Pairs([REDACTED])"),
        }
    }
}

impl CredentialSource for CliCredentialSource {
    fn cursor(&self) -> Result<Box<dyn CredentialCursor>, CredentialSourceError> {
        match self {
            Self::Single(credential) => Ok(Box::new(SingleCursor {
                credential: Some(credential.clone()),
            })),
            Self::Cartesian {
                users,
                password_file,
                deduplicate,
            } => Ok(Box::new(CartesianCursor::open(
                users,
                password_file,
                *deduplicate,
            )?)),
            Self::Pairs {
                path,
                format,
                deduplicate,
            } => Ok(Box::new(PairCursor::open(path, *format, *deduplicate)?)),
        }
    }
}

struct SingleCursor {
    credential: Option<Credential>,
}

impl CredentialCursor for SingleCursor {
    fn next_credential(&mut self) -> Result<Option<Credential>, CredentialSourceError> {
        Ok(self.credential.take())
    }
}

struct BoundedDedup<T: Eq + Hash + Clone> {
    seen: HashSet<T>,
    limit: usize,
}

impl<T: Eq + Hash + Clone> BoundedDedup<T> {
    fn new(limit: usize) -> Self {
        Self {
            seen: HashSet::new(),
            limit,
        }
    }

    /// Returns `true` when the value should be emitted.
    ///
    /// Once the configured bound is reached, new values are emitted without
    /// being remembered; memory therefore remains bounded, at the cost of
    /// allowing duplicates that first appear after the cache is full.
    fn allow(&mut self, value: &T) -> bool {
        if self.seen.contains(value) {
            return false;
        }
        if self.seen.len() < self.limit {
            self.seen.insert(value.clone());
        }
        true
    }
}

struct CredentialLineReader {
    path: PathBuf,
    reader: BufReader<File>,
    line_number: usize,
    first_line: bool,
    skip_lf: bool,
}

impl CredentialLineReader {
    fn open(path: &Path) -> Result<Self, CredentialSourceError> {
        let file = File::open(path).map_err(|error| {
            CredentialSourceError::new(format!(
                "cannot open credential file `{}`: {error}",
                path.display()
            ))
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            reader: BufReader::new(file),
            line_number: 0,
            first_line: true,
            skip_lf: false,
        })
    }

    fn error(&self, line_number: usize, message: impl AsRef<str>) -> CredentialSourceError {
        CredentialSourceError::new(format!(
            "credential file `{}` line {line_number}: {}",
            self.path.display(),
            message.as_ref()
        ))
    }

    fn next_content_line(&mut self) -> Result<Option<(usize, String)>, CredentialSourceError> {
        loop {
            let Some(bytes) = self.read_line_bytes()? else {
                return Ok(None);
            };
            self.line_number += 1;
            let mut bytes = bytes;
            if self.first_line {
                self.first_line = false;
                if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    bytes.drain(..3);
                }
            }
            let line = String::from_utf8(bytes)
                .map_err(|_| self.error(self.line_number, "line is not valid UTF-8"))?;
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            return Ok(Some((self.line_number, line)));
        }
    }

    fn read_line_bytes(&mut self) -> Result<Option<Vec<u8>>, CredentialSourceError> {
        let mut line = Vec::new();
        let mut saw_any = false;
        loop {
            let buf = self.reader.fill_buf().map_err(|error| {
                CredentialSourceError::new(format!(
                    "cannot read credential file `{}`: {error}",
                    self.path.display()
                ))
            })?;
            if buf.is_empty() {
                return if saw_any { Ok(Some(line)) } else { Ok(None) };
            }
            let mut consumed = 0;
            let mut found = false;
            let mut exceeded = false;
            for &byte in buf {
                consumed += 1;
                if self.skip_lf {
                    self.skip_lf = false;
                    if byte == b'\n' {
                        continue;
                    }
                }
                if byte == b'\n' || byte == b'\r' {
                    if byte == b'\r' {
                        self.skip_lf = true;
                    }
                    saw_any = true;
                    found = true;
                    break;
                }
                line.push(byte);
                saw_any = true;
                if line.len() > MAX_CREDENTIAL_LINE_BYTES {
                    exceeded = true;
                    break;
                }
            }
            self.reader.consume(consumed);
            if exceeded {
                return Err(self.error(
                    self.line_number + 1,
                    format!("line exceeds {MAX_CREDENTIAL_LINE_BYTES} bytes"),
                ));
            }
            if found {
                return Ok(Some(line));
            }
        }
    }
}

enum UserCursor {
    Single(Option<String>),
    File {
        reader: CredentialLineReader,
        seen: BoundedDedup<String>,
        deduplicate: bool,
    },
}

impl UserCursor {
    fn open(spec: &UserSourceSpec, deduplicate: bool) -> Result<Self, CredentialSourceError> {
        match spec {
            UserSourceSpec::Single(user) => Ok(Self::Single(Some(user.clone()))),
            UserSourceSpec::File(path) => Ok(Self::File {
                reader: CredentialLineReader::open(path)?,
                seen: BoundedDedup::new(MAX_DEDUP_ENTRIES),
                deduplicate,
            }),
        }
    }

    fn next_username(&mut self) -> Result<Option<String>, CredentialSourceError> {
        match self {
            Self::Single(user) => Ok(user.take()),
            Self::File {
                reader,
                seen,
                deduplicate,
            } => loop {
                let Some((line_number, line)) = reader.next_content_line()? else {
                    return Ok(None);
                };
                if let Err(message) = validate_username(&line) {
                    return Err(reader.error(line_number, message));
                }
                if *deduplicate && !seen.allow(&line) {
                    continue;
                }
                return Ok(Some(line));
            },
        }
    }
}

struct PasswordCursor {
    reader: CredentialLineReader,
    deduplicate: bool,
    seen: BoundedDedup<String>,
    pending_first: Option<String>,
}

impl PasswordCursor {
    fn open(path: &Path, deduplicate: bool) -> Result<Self, CredentialSourceError> {
        let reader = CredentialLineReader::open(path)?;
        let mut cursor = Self {
            reader,
            deduplicate,
            seen: BoundedDedup::new(MAX_DEDUP_ENTRIES),
            pending_first: None,
        };
        let Some(first) = cursor.read_next()? else {
            return Err(CredentialSourceError::new(format!(
                "password file `{}` contains no credentials",
                path.display()
            )));
        };
        cursor.pending_first = Some(first);
        Ok(cursor)
    }

    fn read_next(&mut self) -> Result<Option<String>, CredentialSourceError> {
        loop {
            let Some((line_number, line)) = self.reader.next_content_line()? else {
                return Ok(None);
            };
            if let Err(message) = validate_password(&line) {
                return Err(self.reader.error(line_number, message));
            }
            if self.deduplicate && !self.seen.allow(&line) {
                continue;
            }
            return Ok(Some(line));
        }
    }

    fn next_password(&mut self) -> Result<Option<String>, CredentialSourceError> {
        if let Some(first) = self.pending_first.take() {
            return Ok(Some(first));
        }
        self.read_next()
    }
}

struct CartesianCursor {
    users: UserCursor,
    password_file: PathBuf,
    deduplicate: bool,
    current_user: Option<String>,
    passwords: PasswordCursor,
}

impl CartesianCursor {
    fn open(
        users_spec: &UserSourceSpec,
        password_file: &Path,
        deduplicate: bool,
    ) -> Result<Self, CredentialSourceError> {
        let mut users = UserCursor::open(users_spec, deduplicate)?;
        let Some(first_user) = users.next_username()? else {
            let message = match users_spec {
                UserSourceSpec::Single(_) => "username source contains no credentials".to_owned(),
                UserSourceSpec::File(path) => {
                    format!("username file `{}` contains no credentials", path.display())
                }
            };
            return Err(CredentialSourceError::new(message));
        };
        let passwords = PasswordCursor::open(password_file, deduplicate)?;
        Ok(Self {
            users,
            password_file: password_file.to_path_buf(),
            deduplicate,
            current_user: Some(first_user),
            passwords,
        })
    }
}

impl CredentialCursor for CartesianCursor {
    fn next_credential(&mut self) -> Result<Option<Credential>, CredentialSourceError> {
        loop {
            let Some(user) = self.current_user.clone() else {
                return Ok(None);
            };
            if let Some(password) = self.passwords.next_password()? {
                return Ok(Some(Credential::new(user, password)));
            }
            let Some(next_user) = self.users.next_username()? else {
                self.current_user = None;
                return Ok(None);
            };
            self.current_user = Some(next_user);
            self.passwords = PasswordCursor::open(&self.password_file, self.deduplicate)?;
        }
    }
}

struct PairCursor {
    reader: CredentialLineReader,
    format: PairFormat,
    deduplicate: bool,
    seen: BoundedDedup<(String, String)>,
}

impl PairCursor {
    fn open(
        path: &Path,
        format: PairFormat,
        deduplicate: bool,
    ) -> Result<Self, CredentialSourceError> {
        Ok(Self {
            reader: CredentialLineReader::open(path)?,
            format,
            deduplicate,
            seen: BoundedDedup::new(MAX_DEDUP_ENTRIES),
        })
    }
}

impl CredentialCursor for PairCursor {
    fn next_credential(&mut self) -> Result<Option<Credential>, CredentialSourceError> {
        loop {
            let Some((line_number, line)) = self.reader.next_content_line()? else {
                return Ok(None);
            };
            let (user, password) = parse_pair_line(&line, self.format)
                .map_err(|message| self.reader.error(line_number, message))?;
            if let Err(message) = validate_username(&user) {
                return Err(self.reader.error(line_number, message));
            }
            if let Err(message) = validate_password(&password) {
                return Err(self.reader.error(line_number, message));
            }
            if self.deduplicate && !self.seen.allow(&(user.clone(), password.clone())) {
                continue;
            }
            return Ok(Some(Credential::new(user, password)));
        }
    }
}

fn parse_pair_line(line: &str, format: PairFormat) -> Result<(String, String), String> {
    match format {
        PairFormat::Colon => {
            let Some((user, password)) = line.split_once(':') else {
                return Err("expected username:password".to_owned());
            };
            Ok((user.to_owned(), password.to_owned()))
        }
        PairFormat::Csv => parse_delimited_pair(line, ','),
        PairFormat::Tsv => parse_delimited_pair(line, '\t'),
    }
}

fn parse_delimited_pair(line: &str, delimiter: char) -> Result<(String, String), String> {
    let chars: Vec<char> = line.chars().collect();
    let mut fields: Vec<String> = Vec::new();
    let mut index = 0;
    loop {
        let mut field = String::new();
        if index < chars.len() && chars[index] == '"' {
            index += 1;
            let mut closed = false;
            while index < chars.len() {
                if chars[index] == '"' {
                    if index + 1 < chars.len() && chars[index + 1] == '"' {
                        field.push('"');
                        index += 2;
                    } else {
                        index += 1;
                        closed = true;
                        break;
                    }
                } else {
                    field.push(chars[index]);
                    index += 1;
                }
            }
            if !closed {
                return Err("unterminated quoted field".to_owned());
            }
            if index < chars.len() && chars[index] != delimiter {
                return Err("unexpected characters after closing quote".to_owned());
            }
        } else {
            while index < chars.len() && chars[index] != delimiter {
                if chars[index] == '"' {
                    return Err("unexpected quote in unquoted field".to_owned());
                }
                field.push(chars[index]);
                index += 1;
            }
        }
        fields.push(field);
        if index >= chars.len() {
            break;
        }
        index += 1;
        if fields.len() >= 2 {
            return Err("expected exactly two fields".to_owned());
        }
    }
    if fields.len() != 2 {
        return Err("expected exactly two fields".to_owned());
    }
    Ok((fields.remove(0), fields.remove(0)))
}

fn validate_username(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err("username must be non-empty and must not contain control characters");
    }
    Ok(())
}

fn validate_password(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() {
        return Err("password must be non-empty");
    }
    if raw.chars().any(char::is_control) {
        return Err("password must not contain control characters");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        fn new(contents: &[u8]) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "ophydra-credentials-{}-{id}.txt",
                std::process::id()
            ));
            std::fs::write(&path, contents).expect("writes temp credential file");
            Self { path }
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn collect(source: &CliCredentialSource) -> Vec<(String, String)> {
        let mut cursor = source.cursor().expect("cursor opens");
        let mut out = Vec::new();
        while let Some(credential) = cursor.next_credential().expect("cursor advances") {
            out.push((
                credential.username().to_owned(),
                credential.expose_password().to_owned(),
            ));
        }
        out
    }

    #[test]
    fn line_reader_normalizes_bom_crlf_comments_and_blank_lines() {
        let file =
            TempFile::new(b"\xEF\xBB\xBF# comment\r\nfirst\r\n\r\n  # indented\r\nsecond\rlast\n");
        let mut reader = CredentialLineReader::open(&file.path).expect("opens");
        let first = reader.next_content_line().expect("read").expect("line");
        assert_eq!(first.1, "first");
        let second = reader.next_content_line().expect("read").expect("line");
        assert_eq!(second.1, "second");
        let third = reader.next_content_line().expect("read").expect("line");
        assert_eq!(third.1, "last");
        assert!(reader.next_content_line().expect("read").is_none());
    }

    #[test]
    fn line_reader_rejects_oversized_and_invalid_lines_without_leaking_values() {
        let long = format!("secret-value-{}", "x".repeat(MAX_CREDENTIAL_LINE_BYTES));
        let file = TempFile::new(long.as_bytes());
        let mut reader = CredentialLineReader::open(&file.path).expect("opens");
        let error = reader.next_content_line().expect_err("too long");
        assert!(error.to_string().contains("exceeds"));
        assert!(!error.to_string().contains("secret-value"));

        let invalid = TempFile::new(&[b'a', 0xFF, b'b', b'\n']);
        let mut reader = CredentialLineReader::open(&invalid.path).expect("opens");
        let error = reader.next_content_line().expect_err("invalid utf8");
        assert!(error.to_string().contains("not valid UTF-8"));
    }

    #[test]
    fn cartesian_source_streams_in_order_and_deduplicates_per_list() {
        let users = TempFile::new(b"alice\nbob\nalice\n");
        let passwords = TempFile::new(b"one\ntwo\none\n");
        let source = CliCredentialSource::Cartesian {
            users: UserSourceSpec::File(users.path.clone()),
            password_file: passwords.path.clone(),
            deduplicate: true,
        };
        assert_eq!(
            collect(&source),
            vec![
                ("alice".to_owned(), "one".to_owned()),
                ("alice".to_owned(), "two".to_owned()),
                ("bob".to_owned(), "one".to_owned()),
                ("bob".to_owned(), "two".to_owned()),
            ]
        );
    }

    #[test]
    fn cartesian_source_supports_single_user_and_rejects_empty_files() {
        let passwords = TempFile::new(b"one\r\ntwo\r\n");
        let source = CliCredentialSource::Cartesian {
            users: UserSourceSpec::Single("labuser".to_owned()),
            password_file: passwords.path.clone(),
            deduplicate: false,
        };
        assert_eq!(
            collect(&source),
            vec![
                ("labuser".to_owned(), "one".to_owned()),
                ("labuser".to_owned(), "two".to_owned()),
            ]
        );

        let empty = TempFile::new(b"\xEF\xBB\xBF\n# only comment\n");
        let bad = CliCredentialSource::Cartesian {
            users: UserSourceSpec::Single("labuser".to_owned()),
            password_file: empty.path.clone(),
            deduplicate: false,
        };
        let error = match bad.cursor() {
            Ok(_) => panic!("empty password file must fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("contains no credentials"));
    }

    #[test]
    fn pair_files_support_colon_csv_and_tsv_without_leaking_malformed_values() {
        let colon = TempFile::new(b"alice:p:a:ss\nbob:secret\n");
        let source = CliCredentialSource::Pairs {
            path: colon.path.clone(),
            format: PairFormat::Colon,
            deduplicate: false,
        };
        assert_eq!(
            collect(&source),
            vec![
                ("alice".to_owned(), "p:a:ss".to_owned()),
                ("bob".to_owned(), "secret".to_owned()),
            ]
        );

        let csv = TempFile::new(b"\"alice,one\",\"p\"\"ass\"\nbob,plain\n");
        let source = CliCredentialSource::Pairs {
            path: csv.path.clone(),
            format: PairFormat::Csv,
            deduplicate: false,
        };
        assert_eq!(
            collect(&source),
            vec![
                ("alice,one".to_owned(), "p\"ass".to_owned()),
                ("bob".to_owned(), "plain".to_owned()),
            ]
        );

        let tsv = TempFile::new(b"alice\t\"pass with spaces\"\n");
        let source = CliCredentialSource::Pairs {
            path: tsv.path.clone(),
            format: PairFormat::Tsv,
            deduplicate: false,
        };
        assert_eq!(
            collect(&source),
            vec![("alice".to_owned(), "pass with spaces".to_owned())]
        );

        let malformed = TempFile::new(b"alice:secret\nno-delimiter\n");
        let source = CliCredentialSource::Pairs {
            path: malformed.path.clone(),
            format: PairFormat::Colon,
            deduplicate: false,
        };
        let mut cursor = source.cursor().expect("opens");
        let first = cursor.next_credential().expect("first").expect("pair");
        assert_eq!(first.username(), "alice");
        let error = cursor.next_credential().expect_err("malformed line");
        let text = error.to_string();
        assert!(text.contains("line 2"));
        assert!(text.contains("expected username:password"));
        assert!(!text.contains("no-delimiter"));
    }

    #[test]
    fn pair_dedup_collapses_duplicates_and_debug_redacts_values() {
        let pairs = TempFile::new(b"alice:secret\nalice:secret\nbob:other\n");
        let source = CliCredentialSource::Pairs {
            path: pairs.path.clone(),
            format: PairFormat::Colon,
            deduplicate: true,
        };
        assert_eq!(
            collect(&source),
            vec![
                ("alice".to_owned(), "secret".to_owned()),
                ("bob".to_owned(), "other".to_owned()),
            ]
        );
        let debug = format!("{source:?}");
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("secret"));
        assert!(!debug.contains("bob"));
    }

    #[test]
    fn credential_values_are_rejected_when_containing_control_characters() {
        let file = TempFile::new(b"alice:bad\x01pass\n");
        let source = CliCredentialSource::Pairs {
            path: file.path.clone(),
            format: PairFormat::Colon,
            deduplicate: false,
        };
        let error = source
            .cursor()
            .expect("opens")
            .next_credential()
            .expect_err("control character");
        let text = error.to_string();
        assert!(text.contains("line 1"));
        assert!(!text.contains("bad"));
        assert!(!text.contains("bad\u{1}pass"));
    }
}
