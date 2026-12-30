//! Bounded attempt scheduler with deadlines and cancellation.
//!
//! At most `max_concurrency` attempt tasks exist at any moment. Each task
//! races the adapter check against the per-attempt timeout and the run-level
//! cancellation token. Cancellation is enforced by dropping the check future,
//! so an unresponsive adapter cannot block shutdown.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ophydra_core::errors::{AdapterError, ErrorCategory};
use ophydra_core::events::{AuditEvent, Component, EventKind, EventSink};
use ophydra_core::ids::AuditRunId;
use ophydra_core::models::{
    AuditFinding, CheckOutcome, ExecutionBudget, ExecutionContext, TargetDescriptor,
};
use ophydra_core::state::ExecutionStatus;
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use tokio::task::{Id, JoinError, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// How the scheduler stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Termination {
    /// Every attempt produced a finding.
    Completed,
    /// The caller requested cancellation.
    Cancelled,
    /// The total run deadline was reached.
    TimedOut,
}

enum AttemptCompletion {
    Finished(AuditFinding),
    Interrupted,
}

/// Executes one attempt per target under the given budget.
///
/// Findings are returned in target order regardless of completion order, and
/// `attempt_finished` events are emitted in that same deterministic order.
pub(crate) async fn execute_attempts(
    run_id: AuditRunId,
    adapter: Arc<dyn ProtocolAdapter>,
    context: &ExecutionContext,
    targets: &[TargetDescriptor],
    budget: ExecutionBudget,
    cancellation: CancellationToken,
    sink: &dyn EventSink,
) -> (Vec<AuditFinding>, Termination) {
    let run_token = cancellation.child_token();
    let deadline = Instant::now() + budget.run_timeout();
    let max_concurrency = budget.max_concurrency() as usize;

    let mut join_set: JoinSet<(usize, AttemptCompletion)> = JoinSet::new();
    let mut task_indices: HashMap<Id, usize> = HashMap::new();
    let mut results: Vec<Option<AuditFinding>> = vec![None; targets.len()];
    let mut started = vec![false; targets.len()];
    let mut next_index = 0usize;
    let mut termination: Option<Termination> = None;

    loop {
        if termination.is_none() {
            if run_token.is_cancelled() {
                termination = Some(Termination::Cancelled);
            } else if Instant::now() >= deadline {
                termination = Some(Termination::TimedOut);
                run_token.cancel();
            }
        }

        while termination.is_none()
            && join_set.len() < max_concurrency
            && next_index < targets.len()
        {
            if Instant::now() >= deadline {
                termination = Some(Termination::TimedOut);
                run_token.cancel();
                break;
            }
            let index = next_index;
            next_index += 1;
            started[index] = true;
            let target = &targets[index];

            let started_event = AuditEvent::new(
                run_id,
                Component::Engine,
                EventKind::AttemptStarted,
                ExecutionStatus::Running,
            )
            .with_target(target.id.clone())
            .with_metadata([("label", target.label.as_str())]);
            sink.emit(&started_event);

            let task_adapter = Arc::clone(&adapter);
            let task_context = context.clone();
            let task_token = run_token.clone();
            let request = CheckRequest {
                target: target.id.clone(),
                options: target.options.clone(),
            };
            let attempt_timeout = budget.attempt_timeout();
            let handle = join_set.spawn(async move {
                let completion = run_attempt(
                    task_adapter.as_ref(),
                    &task_context,
                    request,
                    attempt_timeout,
                    &task_token,
                )
                .await;
                (index, completion)
            });
            task_indices.insert(handle.id(), index);
        }

        if join_set.is_empty() {
            if termination.is_some() || next_index >= targets.len() {
                break;
            }
            continue;
        }

        if termination.is_some() {
            // No new attempts are launched; drain interrupted tasks. Their
            // futures observe cancellation promptly, so draining is bounded.
            if let Some(joined) = join_set.join_next().await {
                record_join_result(joined, &mut task_indices, targets, &mut results);
            }
        } else {
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::select! {
                biased;
                () = run_token.cancelled() => {
                    termination = Some(Termination::Cancelled);
                }
                () = tokio::time::sleep(remaining) => {
                    termination = Some(Termination::TimedOut);
                    run_token.cancel();
                }
                joined = join_set.join_next() => {
                    if let Some(joined) = joined {
                        record_join_result(joined, &mut task_indices, targets, &mut results);
                    }
                }
            }
        }
    }

    let termination = termination.unwrap_or(Termination::Completed);

    for index in 0..targets.len() {
        if results[index].is_none() {
            let (outcome, category, detail) = match (termination, started[index]) {
                (Termination::Completed, _) => (
                    CheckOutcome::Inconclusive,
                    ErrorCategory::Internal,
                    "attempt ended without a finding",
                ),
                (Termination::TimedOut, true) => (
                    CheckOutcome::Inconclusive,
                    ErrorCategory::Timeout,
                    "run deadline exceeded before the attempt completed",
                ),
                (Termination::TimedOut, false) => (
                    CheckOutcome::Skipped,
                    ErrorCategory::Timeout,
                    "run deadline exceeded before the attempt started",
                ),
                (Termination::Cancelled, true) => (
                    CheckOutcome::Skipped,
                    ErrorCategory::Cancelled,
                    "run was cancelled before the attempt completed",
                ),
                (Termination::Cancelled, false) => (
                    CheckOutcome::Skipped,
                    ErrorCategory::Cancelled,
                    "run was cancelled before the attempt started",
                ),
            };
            results[index] = Some(AuditFinding {
                target: targets[index].id.clone(),
                outcome,
                error_category: Some(category),
                detail: detail.to_owned(),
            });
        }
    }

    let findings: Vec<AuditFinding> = results
        .into_iter()
        .enumerate()
        .map(|(index, slot)| {
            slot.unwrap_or_else(|| AuditFinding {
                target: targets[index].id.clone(),
                outcome: CheckOutcome::Inconclusive,
                error_category: Some(ErrorCategory::Internal),
                detail: "attempt finished without producing a finding".to_owned(),
            })
        })
        .collect();

    for finding in &findings {
        let mut finished_event = AuditEvent::new(
            run_id,
            Component::Adapter,
            EventKind::AttemptFinished,
            ExecutionStatus::Running,
        )
        .with_target(finding.target.clone())
        .with_outcome(finding.outcome)
        .with_metadata([("detail", finding.detail.as_str())]);
        if let Some(category) = finding.error_category {
            finished_event = finished_event.with_error_category(category);
        }
        sink.emit(&finished_event);
    }

    (findings, termination)
}

async fn run_attempt(
    adapter: &dyn ProtocolAdapter,
    context: &ExecutionContext,
    request: CheckRequest,
    attempt_timeout: Duration,
    token: &CancellationToken,
) -> AttemptCompletion {
    if token.is_cancelled() {
        return AttemptCompletion::Interrupted;
    }
    let target = request.target.clone();
    let timeout_response = CheckResponse::Error(AdapterError::timeout(format!(
        "attempt exceeded the {} ms timeout",
        attempt_timeout.as_millis()
    )));
    tokio::select! {
        biased;
        () = token.cancelled() => AttemptCompletion::Interrupted,
        result = tokio::time::timeout(attempt_timeout, adapter.check(context, request)) => {
            match result {
                Ok(response) => AttemptCompletion::Finished(AuditFinding::from_adapter_response(target, &response)),
                Err(_) => AttemptCompletion::Finished(AuditFinding::from_adapter_response(target, &timeout_response)),
            }
        }
    }
}

fn record_join_result(
    joined: Result<(usize, AttemptCompletion), JoinError>,
    task_indices: &mut HashMap<Id, usize>,
    targets: &[TargetDescriptor],
    results: &mut [Option<AuditFinding>],
) {
    match joined {
        Ok((index, AttemptCompletion::Finished(finding))) => {
            results[index] = Some(finding);
        }
        Ok((_, AttemptCompletion::Interrupted)) => {
            // Left empty; finalized as skipped/inconclusive according to termination.
        }
        Err(join_error) => {
            if let Some(index) = task_indices.remove(&join_error.id()) {
                let response = CheckResponse::Error(AdapterError::internal(format!(
                    "adapter task failed: {join_error}"
                )));
                results[index] = Some(AuditFinding::from_adapter_response(
                    targets[index].id.clone(),
                    &response,
                ));
            }
        }
    }
}
