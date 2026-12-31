//! Versioned SQLite audit history persistence.
//!
//! The store keeps the structured [`AuditResult`] plus the validated
//! configuration snapshot needed to replay a run. Milestone 1-3 simulations
//! never contain real credentials, so the database stores only synthetic lab
//! data. Schema changes are applied as numbered migrations tracked through
//! `PRAGMA user_version`; opening a database created by a newer binary fails
//! closed instead of silently downgrading.

use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use ophydra_core::ids::{AdapterId, AuditRunId};
use ophydra_core::models::{AuditResult, ResultSummary};
use ophydra_core::state::ExecutionStatus;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

/// Schema version understood by this crate.
pub const SCHEMA_VERSION: u32 = 1;

const MIGRATION_V1: &str = r#"
CREATE TABLE runs (
    run_id TEXT PRIMARY KEY NOT NULL,
    recorded_at_ns INTEGER NOT NULL,
    adapter TEXT NOT NULL,
    status TEXT NOT NULL,
    source TEXT NOT NULL,
    replayed_from TEXT NULL,
    config_toml TEXT NOT NULL,
    result_json TEXT NOT NULL,
    FOREIGN KEY (replayed_from) REFERENCES runs(run_id)
);
CREATE INDEX runs_recorded_at_ns_idx ON runs(recorded_at_ns DESC);
"#;

/// How a run was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunSource {
    /// Built-in deterministic demo plan.
    Demo,
    /// Configuration file executed through `ophydra run`.
    Run,
    /// Replay of a previously stored run.
    Replay,
}

impl RunSource {
    /// Returns the stable snake_case representation stored in SQLite and JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Demo => "demo",
            Self::Run => "run",
            Self::Replay => "replay",
        }
    }

    fn from_db(value: &str) -> Result<Self, StoreError> {
        match value {
            "demo" => Ok(Self::Demo),
            "run" => Ok(Self::Run),
            "replay" => Ok(Self::Replay),
            other => Err(StoreError::InvalidStoredData(format!(
                "unknown run source `{other}`"
            ))),
        }
    }
}

/// Error returned by [`RunStore`] operations.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failure.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// JSON serialization failure for the stored result.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Filesystem failure while creating directories for the database.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The database was created by a newer, unsupported schema version.
    #[error("unsupported database schema version {found}; this binary supports up to {supported}")]
    UnsupportedSchema {
        /// Schema version found in the database.
        found: u32,
        /// Highest schema version supported by this crate.
        supported: u32,
    },
    /// A stored row could not be decoded.
    #[error("stored run data is invalid: {0}")]
    InvalidStoredData(String),
    /// A run with the same identifier already exists.
    #[error("a run with id `{0}` already exists")]
    DuplicateRun(AuditRunId),
}

/// Complete persisted audit run: result, metadata and replayable configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredRun {
    /// Identifier of the run.
    pub run_id: AuditRunId,
    /// UTC time at which the run was stored.
    pub recorded_at: Timestamp,
    /// Adapter that executed the run.
    pub adapter: AdapterId,
    /// Terminal run status.
    pub status: ExecutionStatus,
    /// How the run was produced.
    pub source: RunSource,
    /// Original run identifier when this run is a replay.
    pub replayed_from: Option<AuditRunId>,
    /// Validated configuration snapshot used to execute (and replay) the run.
    pub config_toml: String,
    /// Structured audit result.
    pub result: AuditResult,
}

impl StoredRun {
    /// Creates a run record stamped with the current UTC time.
    ///
    /// `adapter` and `status` are taken from `result` so the stored metadata
    /// cannot diverge from the result document.
    #[must_use]
    pub fn new(
        result: AuditResult,
        source: RunSource,
        config_toml: impl Into<String>,
        replayed_from: Option<AuditRunId>,
    ) -> Self {
        Self::at(Timestamp::now(), result, source, config_toml, replayed_from)
    }

    /// Creates a run record with an explicit timestamp (used by tests and imports).
    #[must_use]
    pub fn at(
        recorded_at: Timestamp,
        result: AuditResult,
        source: RunSource,
        config_toml: impl Into<String>,
        replayed_from: Option<AuditRunId>,
    ) -> Self {
        Self {
            run_id: result.run_id,
            recorded_at,
            adapter: result.adapter.clone(),
            status: result.status,
            source,
            replayed_from,
            config_toml: config_toml.into(),
            result,
        }
    }
}

/// Compact history listing entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    /// Identifier of the run.
    pub run_id: AuditRunId,
    /// UTC time at which the run was stored.
    pub recorded_at: Timestamp,
    /// Adapter that executed the run.
    pub adapter: AdapterId,
    /// Terminal run status.
    pub status: ExecutionStatus,
    /// How the run was produced.
    pub source: RunSource,
    /// Original run identifier when this run is a replay.
    pub replayed_from: Option<AuditRunId>,
    /// Aggregated outcome counts.
    pub summary: ResultSummary,
}

/// Handle to an SQLite database containing Ophydra run history.
pub struct RunStore {
    conn: Connection,
}

impl fmt::Debug for RunStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunStore").finish_non_exhaustive()
    }
}

struct RawStoredRow {
    run_id: String,
    recorded_at_ns: i64,
    adapter: String,
    status: String,
    source: String,
    replayed_from: Option<String>,
    config_toml: String,
    result_json: String,
}

struct RawSummaryRow {
    run_id: String,
    recorded_at_ns: i64,
    adapter: String,
    status: String,
    source: String,
    replayed_from: Option<String>,
    result_json: String,
}

impl RunStore {
    /// Opens (creating if needed) the database at `path` and applies pending
    /// migrations. Missing parent directories are created.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    /// Opens a private in-memory database (useful for tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::from_connection(conn)
    }

    fn from_connection(mut conn: Connection) -> Result<Self, StoreError> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        apply_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Returns the current database schema version.
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        let version: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))?;
        Ok(u32::try_from(version).unwrap_or(0))
    }

    /// Number of stored runs.
    pub fn count_runs(&self) -> Result<u64, StoreError> {
        self.count_runs_filtered(None, None)
    }

    /// Counts stored runs, optionally filtered by status and source.
    pub fn count_runs_filtered(
        &self,
        status: Option<ExecutionStatus>,
        source: Option<RunSource>,
    ) -> Result<u64, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM runs \
             WHERE (?1 IS NULL OR status = ?1) AND (?2 IS NULL OR source = ?2)",
            params![
                status.map(ExecutionStatus::as_str),
                source.map(RunSource::as_str)
            ],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Counts stored runs grouped by execution status, sorted by status name.
    pub fn count_by_status(&self) -> Result<Vec<(ExecutionStatus, u64)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM runs GROUP BY status")?;
        let rows = statement
            .query_map([], |row| {
                let status: String = row.get(0)?;
                let count: i64 = row.get(1)?;
                Ok((status, count))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut counts = Vec::with_capacity(rows.len());
        for (status, count) in rows {
            counts.push((parse_status(&status)?, u64::try_from(count).unwrap_or(0)));
        }
        counts.sort_by_key(|(status, _)| status.as_str());
        Ok(counts)
    }

    /// Persists a run. Fails with [`StoreError::DuplicateRun`] if the id exists.
    pub fn save_run(&self, run: &StoredRun) -> Result<(), StoreError> {
        if self.exists(run.run_id)? {
            return Err(StoreError::DuplicateRun(run.run_id));
        }
        let result_json = serde_json::to_string(&run.result)?;
        let recorded_at_ns = i64::try_from(run.recorded_at.as_nanosecond())
            .map_err(|_| StoreError::InvalidStoredData("recorded_at out of range".to_owned()))?;
        self.conn.execute(
            "INSERT INTO runs (run_id, recorded_at_ns, adapter, status, source, replayed_from, config_toml, result_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                run.run_id.to_string(),
                recorded_at_ns,
                run.adapter.as_str(),
                run.status.as_str(),
                run.source.as_str(),
                run.replayed_from.map(|id| id.to_string()),
                run.config_toml,
                result_json,
            ],
        )?;
        Ok(())
    }

    /// Returns whether a run with the given id exists.
    pub fn exists(&self, run_id: AuditRunId) -> Result<bool, StoreError> {
        let exists: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM runs WHERE run_id = ?1)",
            [run_id.to_string()],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    /// Loads a complete stored run by id.
    pub fn get_run(&self, run_id: AuditRunId) -> Result<Option<StoredRun>, StoreError> {
        let raw = self
            .conn
            .query_row(
                "SELECT run_id, recorded_at_ns, adapter, status, source, replayed_from, config_toml, result_json \
                 FROM runs WHERE run_id = ?1",
                [run_id.to_string()],
                |row| {
                    Ok(RawStoredRow {
                        run_id: row.get(0)?,
                        recorded_at_ns: row.get(1)?,
                        adapter: row.get(2)?,
                        status: row.get(3)?,
                        source: row.get(4)?,
                        replayed_from: row.get(5)?,
                        config_toml: row.get(6)?,
                        result_json: row.get(7)?,
                    })
                },
            )
            .optional()?;
        raw.map(decode_stored_run).transpose()
    }

    /// Lists stored runs newest first, up to `limit` entries.
    pub fn list_runs(&self, limit: u32) -> Result<Vec<RunSummary>, StoreError> {
        self.list_runs_filtered(limit, 0, None, None)
    }

    /// Lists stored runs newest first, optionally filtered and paginated.
    ///
    /// `offset` skips the first matching rows after ordering newest first.
    /// Entries written concurrently may shift offsets; callers that need a
    /// stable snapshot should combine this with [`Self::count_runs_filtered`]
    /// and retry on mismatch.
    pub fn list_runs_filtered(
        &self,
        limit: u32,
        offset: u32,
        status: Option<ExecutionStatus>,
        source: Option<RunSource>,
    ) -> Result<Vec<RunSummary>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut statement = self.conn.prepare(
            "SELECT run_id, recorded_at_ns, adapter, status, source, replayed_from, result_json \
             FROM runs \
             WHERE (?1 IS NULL OR status = ?1) AND (?2 IS NULL OR source = ?2) \
             ORDER BY recorded_at_ns DESC, rowid DESC LIMIT ?3 OFFSET ?4",
        )?;
        let rows = statement
            .query_map(
                params![
                    status.map(ExecutionStatus::as_str),
                    source.map(RunSource::as_str),
                    i64::from(limit),
                    i64::from(offset)
                ],
                |row| {
                    Ok(RawSummaryRow {
                        run_id: row.get(0)?,
                        recorded_at_ns: row.get(1)?,
                        adapter: row.get(2)?,
                        status: row.get(3)?,
                        source: row.get(4)?,
                        replayed_from: row.get(5)?,
                        result_json: row.get(6)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(decode_summary).collect()
    }
}

fn apply_migrations(conn: &mut Connection) -> Result<(), StoreError> {
    let current: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let current = u32::try_from(current).unwrap_or(u32::MAX);
    if current > SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchema {
            found: current,
            supported: SCHEMA_VERSION,
        });
    }
    if current >= SCHEMA_VERSION {
        return Ok(());
    }

    // Take the write lock before re-reading the version so two processes
    // opening a brand-new database concurrently cannot both try to create it.
    let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current_in_transaction: i64 =
        transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let current_in_transaction = u32::try_from(current_in_transaction).unwrap_or(u32::MAX);
    if current_in_transaction > SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchema {
            found: current_in_transaction,
            supported: SCHEMA_VERSION,
        });
    }
    if current_in_transaction < 1 {
        transaction.execute_batch(MIGRATION_V1)?;
        transaction.pragma_update(None, "user_version", 1)?;
    }
    transaction.commit()?;
    Ok(())
}

fn parse_run_id(value: &str, field: &str) -> Result<AuditRunId, StoreError> {
    value
        .parse()
        .map_err(|error| StoreError::InvalidStoredData(format!("{field}: {error}")))
}

fn parse_recorded_at(nanoseconds: i64) -> Result<Timestamp, StoreError> {
    Timestamp::from_nanosecond(i128::from(nanoseconds))
        .map_err(|error| StoreError::InvalidStoredData(format!("recorded_at: {error}")))
}

fn parse_adapter(value: &str) -> Result<AdapterId, StoreError> {
    value
        .parse()
        .map_err(|error| StoreError::InvalidStoredData(format!("adapter: {error}")))
}

fn parse_status(value: &str) -> Result<ExecutionStatus, StoreError> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .map_err(|error| StoreError::InvalidStoredData(format!("status: {error}")))
}

fn parse_replayed_from(value: Option<String>) -> Result<Option<AuditRunId>, StoreError> {
    value
        .map(|raw| parse_run_id(&raw, "replayed_from"))
        .transpose()
}

fn parse_result(result_json: &str) -> Result<AuditResult, StoreError> {
    serde_json::from_str(result_json)
        .map_err(|error| StoreError::InvalidStoredData(format!("result_json: {error}")))
}

fn decode_stored_run(row: RawStoredRow) -> Result<StoredRun, StoreError> {
    Ok(StoredRun {
        run_id: parse_run_id(&row.run_id, "run_id")?,
        recorded_at: parse_recorded_at(row.recorded_at_ns)?,
        adapter: parse_adapter(&row.adapter)?,
        status: parse_status(&row.status)?,
        source: RunSource::from_db(&row.source)?,
        replayed_from: parse_replayed_from(row.replayed_from)?,
        config_toml: row.config_toml,
        result: parse_result(&row.result_json)?,
    })
}

fn decode_summary(row: RawSummaryRow) -> Result<RunSummary, StoreError> {
    let result = parse_result(&row.result_json)?;
    Ok(RunSummary {
        run_id: parse_run_id(&row.run_id, "run_id")?,
        recorded_at: parse_recorded_at(row.recorded_at_ns)?,
        adapter: parse_adapter(&row.adapter)?,
        status: parse_status(&row.status)?,
        source: RunSource::from_db(&row.source)?,
        replayed_from: parse_replayed_from(row.replayed_from)?,
        summary: result.summary,
    })
}
