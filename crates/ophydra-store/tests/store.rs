//! Persistence tests for the SQLite run store.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::Timestamp;
use ophydra_core::errors::ErrorCategory;
use ophydra_core::ids::{AdapterId, AuditRunId, TargetId};
use ophydra_core::models::{AuditFinding, AuditResult, CheckOutcome};
use ophydra_core::state::ExecutionStatus;
use ophydra_store::{RunSource, RunStore, SCHEMA_VERSION, StoreError, StoredRun};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_db_path(label: &str) -> PathBuf {
    let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir()
        .join(format!("ophydra-store-test-{}", std::process::id()))
        .join(format!("{label}-{unique}.db"))
}

fn timestamp(raw: &str) -> Timestamp {
    raw.parse().expect("valid timestamp")
}

fn sample_result() -> AuditResult {
    sample_result_with_status(ExecutionStatus::Completed)
}

fn sample_result_with_status(status: ExecutionStatus) -> AuditResult {
    let findings = vec![
        AuditFinding {
            target: TargetId::new("lab-accepted").expect("valid target"),
            outcome: CheckOutcome::Passed,
            error_category: None,
            detail: "simulated acceptance".to_owned(),
        },
        AuditFinding {
            target: TargetId::new("lab-timeout").expect("valid target"),
            outcome: CheckOutcome::Inconclusive,
            error_category: Some(ErrorCategory::Timeout),
            detail: "attempt exceeded the 50 ms timeout".to_owned(),
        },
    ];
    AuditResult::new(
        AuditRunId::generate(),
        AdapterId::new("simulator").expect("valid adapter"),
        status,
        findings,
    )
}

fn run_with(recorded_at: &str, status: ExecutionStatus, source: RunSource) -> StoredRun {
    StoredRun::at(
        timestamp(recorded_at),
        sample_result_with_status(status),
        source,
        "version = 1\nadapter = \"simulator\"\n",
        None,
    )
}

fn sample_run(recorded_at: &str) -> StoredRun {
    StoredRun::at(
        timestamp(recorded_at),
        sample_result(),
        RunSource::Run,
        "version = 1\nadapter = \"simulator\"\n",
        None,
    )
}

#[test]
fn in_memory_store_round_trips_and_lists_runs() {
    let store = RunStore::open_in_memory().expect("opens");
    assert_eq!(store.schema_version().expect("version"), SCHEMA_VERSION);
    assert_eq!(store.count_runs().expect("count"), 0);

    let first = sample_run("2026-12-30T10:00:00Z");
    let second = sample_run("2026-12-30T11:00:00Z");
    let replay = StoredRun::at(
        timestamp("2026-12-30T12:00:00Z"),
        sample_result(),
        RunSource::Replay,
        second.config_toml.clone(),
        Some(second.run_id),
    );
    store.save_run(&first).expect("saves first");
    store.save_run(&second).expect("saves second");
    store.save_run(&replay).expect("saves replay");

    assert_eq!(store.count_runs().expect("count"), 3);
    assert!(store.exists(first.run_id).expect("exists"));
    assert_eq!(
        store.get_run(first.run_id).expect("gets"),
        Some(first.clone())
    );
    assert_eq!(
        store.get_run(replay.run_id).expect("gets"),
        Some(replay.clone())
    );
    assert_eq!(store.get_run(AuditRunId::generate()).expect("gets"), None);

    let listed = store.list_runs(10).expect("lists");
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].run_id, replay.run_id, "newest first");
    assert_eq!(listed[1].run_id, second.run_id);
    assert_eq!(listed[2].run_id, first.run_id);
    assert_eq!(listed[0].source, RunSource::Replay);
    assert_eq!(listed[0].replayed_from, Some(second.run_id));
    assert_eq!(listed[0].summary, second.result.summary);

    let counts = store.count_by_status().expect("counts by status");
    assert_eq!(counts, vec![(ExecutionStatus::Completed, 3)]);

    let limited = store.list_runs(2).expect("lists");
    assert_eq!(limited.len(), 2);
    assert!(store.list_runs(0).expect("lists").is_empty());
}

#[test]
fn filtered_listing_counting_and_offset_pagination_work() {
    let store = RunStore::open_in_memory().expect("opens");
    let first = run_with(
        "2026-12-30T10:00:00Z",
        ExecutionStatus::Completed,
        RunSource::Run,
    );
    let second = run_with(
        "2026-12-30T11:00:00Z",
        ExecutionStatus::Failed,
        RunSource::Demo,
    );
    let replay = run_with(
        "2026-12-30T12:00:00Z",
        ExecutionStatus::Completed,
        RunSource::Replay,
    );
    store.save_run(&first).expect("saves first");
    store.save_run(&second).expect("saves second");
    store.save_run(&replay).expect("saves replay");

    assert_eq!(store.count_runs_filtered(None, None).expect("count"), 3);
    assert_eq!(
        store
            .count_runs_filtered(Some(ExecutionStatus::Completed), None)
            .expect("count"),
        2
    );
    assert_eq!(
        store
            .count_runs_filtered(None, Some(RunSource::Demo))
            .expect("count"),
        1
    );
    assert_eq!(
        store
            .count_runs_filtered(Some(ExecutionStatus::Completed), Some(RunSource::Run))
            .expect("count"),
        1
    );
    assert_eq!(
        store
            .count_runs_filtered(Some(ExecutionStatus::TimedOut), Some(RunSource::Replay))
            .expect("count"),
        0
    );

    let completed = store
        .list_runs_filtered(10, 0, Some(ExecutionStatus::Completed), None)
        .expect("lists");
    assert_eq!(
        completed.iter().map(|run| run.run_id).collect::<Vec<_>>(),
        vec![replay.run_id, first.run_id]
    );

    let demo = store
        .list_runs_filtered(10, 0, None, Some(RunSource::Demo))
        .expect("lists");
    assert_eq!(demo.len(), 1);
    assert_eq!(demo[0].run_id, second.run_id);

    let combined = store
        .list_runs_filtered(
            10,
            0,
            Some(ExecutionStatus::Completed),
            Some(RunSource::Run),
        )
        .expect("lists");
    assert_eq!(combined.len(), 1);
    assert_eq!(combined[0].run_id, first.run_id);

    let page = store.list_runs_filtered(1, 1, None, None).expect("lists");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].run_id, second.run_id);

    let second_page = store.list_runs_filtered(2, 1, None, None).expect("lists");
    assert_eq!(
        second_page.iter().map(|run| run.run_id).collect::<Vec<_>>(),
        vec![second.run_id, first.run_id]
    );

    assert!(
        store
            .list_runs_filtered(10, 99, None, None)
            .expect("lists")
            .is_empty()
    );
    assert!(
        store
            .list_runs_filtered(10, 0, Some(ExecutionStatus::TimedOut), None)
            .expect("lists")
            .is_empty()
    );
}

#[test]
fn duplicate_run_ids_are_rejected() {
    let store = RunStore::open_in_memory().expect("opens");
    let run = sample_run("2026-12-30T10:00:00Z");
    store.save_run(&run).expect("saves");
    let error = store.save_run(&run).expect_err("duplicate rejected");
    assert!(matches!(error, StoreError::DuplicateRun(id) if id == run.run_id));
    assert_eq!(store.count_runs().expect("count"), 1);
}

#[test]
fn file_database_persists_across_reopens_and_creates_parent_directories() {
    let path = temp_db_path("reopen");
    let run = {
        let store = RunStore::open(&path).expect("opens file database");
        let run = sample_run("2026-12-30T10:00:00Z");
        store.save_run(&run).expect("saves");
        run
    };

    let reopened = RunStore::open(&path).expect("reopens");
    assert_eq!(reopened.schema_version().expect("version"), SCHEMA_VERSION);
    assert_eq!(reopened.get_run(run.run_id).expect("gets"), Some(run));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn concurrent_opens_of_a_new_database_all_migrate_safely() {
    let path = temp_db_path("concurrent-open");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let path = path.clone();
        let barrier = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let store = RunStore::open(&path)?;
            store.schema_version()
        }));
    }
    for handle in handles {
        let version = handle
            .join()
            .expect("thread completes")
            .expect("concurrent open succeeds");
        assert_eq!(version, SCHEMA_VERSION);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn future_schema_versions_fail_closed() {
    let path = temp_db_path("future-schema");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("creates parent");
    }
    {
        let connection = rusqlite::Connection::open(&path).expect("opens raw database");
        connection
            .pragma_update(None, "user_version", 99)
            .expect("sets user_version");
    }
    let error = RunStore::open(&path).expect_err("must reject newer schema");
    assert!(matches!(
        error,
        StoreError::UnsupportedSchema {
            found: 99,
            supported: SCHEMA_VERSION
        }
    ));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn corrupt_stored_rows_are_reported_as_invalid_data() {
    let path = temp_db_path("corrupt");
    let run = {
        let store = RunStore::open(&path).expect("opens");
        let run = sample_run("2026-12-30T10:00:00Z");
        store.save_run(&run).expect("saves");
        run
    };
    {
        let connection = rusqlite::Connection::open(&path).expect("opens raw database");
        connection
            .execute(
                "UPDATE runs SET result_json = 'not json' WHERE run_id = ?1",
                [run.run_id.to_string()],
            )
            .expect("corrupts row");
    }
    let reopened = RunStore::open(&path).expect("reopens");
    let error = reopened
        .get_run(run.run_id)
        .expect_err("corrupt row must error");
    assert!(matches!(error, StoreError::InvalidStoredData(_)));
    let list_error = reopened.list_runs(10).expect_err("corrupt row must error");
    assert!(matches!(list_error, StoreError::InvalidStoredData(_)));
    let _ = std::fs::remove_file(&path);
}
