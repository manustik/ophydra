//! Bounded attempt scheduler with deadlines, cancellation, per-target pacing,
//! lockout circuit breaking and lazy multi-credential streaming.
//!
//! At most `max_concurrency` attempt tasks exist at any moment. Each target
//! owns an independent lazy credential cursor; the scheduler advances that
//! cursor only when the target is ready for another attempt. The complete
//! Cartesian product is never materialized in memory.
//!
//! In network mode the scheduler also revalidates every target endpoint
//! against the authorized network scope before launch, serializes attempts per
//! endpoint, respects `min_interval_ms` spacing and stops launching further
//! attempts for an endpoint after a `rate_limited` response.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use ophydra_core::credentials::{Credential, CredentialCursor, CredentialSource};
use ophydra_core::errors::{AdapterError, ErrorCategory};
use ophydra_core::events::{AuditEvent, Component, EventKind, EventSink};
use ophydra_core::ids::{AuditRunId, TargetId};
use ophydra_core::models::{
    AuditFinding, CheckOutcome, ExecutionBudget, ExecutionContext, TargetDescriptor,
};
use ophydra_core::redaction::sanitize_text;
use ophydra_core::scope::{NetworkScope, NetworkTarget};
use ophydra_core::state::ExecutionStatus;
use ophydra_core::traits::{CheckRequest, CheckResponse, ProtocolAdapter};
use tokio::task::{Id, JoinError, JoinSet};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

/// Network authorization context for scheduler attempts.
#[derive(Clone, Copy)]
pub(crate) struct NetworkExecution<'a> {
    /// Authorized network scope revalidated before every attempt.
    pub(crate) scope: &'a NetworkScope,
    /// Endpoint per target, computed during engine validation.
    pub(crate) endpoints: &'a [NetworkTarget],
}

/// How the scheduler stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Termination {
    /// Every target finished (or exhausted its credential stream).
    Completed,
    /// The caller requested cancellation.
    Cancelled,
    /// The total run deadline was reached.
    TimedOut,
}

/// Scheduler output returned to the engine.
pub(crate) struct AttemptsOutcome {
    pub(crate) findings: Vec<AuditFinding>,
    pub(crate) termination: Termination,
    /// Accepted credentials per target, in attempt order.
    pub(crate) discovered: Vec<Vec<Credential>>,
}

enum AttemptCompletion {
    Finished(AuditFinding),
    Interrupted,
}

struct EndpointState {
    active: bool,
    next_allowed: Instant,
    open: bool,
}

struct TargetState {
    started: bool,
    in_flight: bool,
    passed: Option<AuditFinding>,
    last_failure: Option<AuditFinding>,
    pending_event: Option<AuditFinding>,
    cursor: Option<Box<dyn CredentialCursor>>,
}

impl TargetState {
    fn new() -> Self {
        Self {
            started: false,
            in_flight: false,
            passed: None,
            last_failure: None,
            pending_event: None,
            cursor: None,
        }
    }
}

enum CredentialAvailability {
    Attempt(Option<Credential>),
    Exhausted,
    Error(String),
}

/// Executes attempts per target under the given budget.
///
/// Findings are returned in target order regardless of completion order, and
/// final `attempt_finished` events are emitted in that same deterministic
/// order. Intermediate attempts that advance a target to another credential
/// emit their own `attempt_finished` event when they complete.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_attempts(
    run_id: AuditRunId,
    adapter: Arc<dyn ProtocolAdapter>,
    context: &ExecutionContext,
    targets: &[TargetDescriptor],
    budget: ExecutionBudget,
    network: Option<NetworkExecution<'_>>,
    credential_source: Option<Arc<dyn CredentialSource>>,
    continue_after_found: bool,
    cancellation: CancellationToken,
    sink: &dyn EventSink,
) -> AttemptsOutcome {
    let run_token = cancellation.child_token();
    let deadline = Instant::now() + budget.run_timeout();
    let max_concurrency = budget.max_concurrency() as usize;
    let min_interval = Duration::from_millis(network.map_or(0, |net| net.scope.min_interval_ms()));
    let has_credential_source = credential_source.is_some();

    let mut join_set: JoinSet<(usize, AttemptCompletion)> = JoinSet::new();
    let mut task_indices: HashMap<Id, usize> = HashMap::new();
    let mut results: Vec<Option<AuditFinding>> = vec![None; targets.len()];
    let mut states: Vec<TargetState> = (0..targets.len()).map(|_| TargetState::new()).collect();
    let mut in_flight_credentials: Vec<Option<Credential>> =
        (0..targets.len()).map(|_| None).collect();
    let mut discovered: Vec<Vec<Credential>> = (0..targets.len()).map(|_| Vec::new()).collect();
    let mut pending: VecDeque<usize> = (0..targets.len()).collect();
    let mut endpoint_states: HashMap<NetworkTarget, EndpointState> = HashMap::new();
    let mut termination: Option<Termination> = None;
    let mut attempts_launched: u32 = 0;

    loop {
        if termination.is_none() {
            if run_token.is_cancelled() {
                termination = Some(Termination::Cancelled);
            } else if Instant::now() >= deadline {
                termination = Some(Termination::TimedOut);
                run_token.cancel();
            }
        }

        let now = Instant::now();
        let mut next_wake: Option<Instant> = None;

        if termination.is_none() {
            let mut position = 0;
            while position < pending.len() && join_set.len() < max_concurrency {
                let index = pending[position];

                if attempts_launched >= budget.max_attempts() {
                    pending.remove(position);
                    if states[index].started
                        && source_is_exhausted(index, credential_source.as_ref(), &mut states)
                    {
                        finalize_exhausted(index, targets, &mut states, &mut results);
                    } else {
                        finalize_budget_exhausted(index, targets, &mut states, &mut results);
                    }
                    continue;
                }

                let Some(net) = network else {
                    let credential =
                        match next_credential_for(index, credential_source.as_ref(), &mut states) {
                            CredentialAvailability::Attempt(credential) => credential,
                            CredentialAvailability::Exhausted => {
                                pending.remove(position);
                                finalize_exhausted(index, targets, &mut states, &mut results);
                                continue;
                            }
                            CredentialAvailability::Error(message) => {
                                pending.remove(position);
                                let finding =
                                    credential_error_finding(targets[index].id.clone(), &message);
                                finalize_with_fallback(index, finding, &mut states, &mut results);
                                continue;
                            }
                        };
                    pending.remove(position);
                    launch_target_attempt(
                        run_id,
                        &adapter,
                        context,
                        targets,
                        index,
                        budget.attempt_timeout(),
                        credential,
                        &run_token,
                        sink,
                        &mut join_set,
                        &mut task_indices,
                        &mut states,
                        &mut in_flight_credentials,
                    );
                    attempts_launched += 1;
                    continue;
                };

                let Some(endpoint) = net.endpoints.get(index).cloned() else {
                    pending.remove(position);
                    let finding = network_denied_finding(
                        targets[index].id.clone(),
                        "network endpoint missing before attempt",
                    );
                    finalize_with_fallback(index, finding, &mut states, &mut results);
                    continue;
                };

                if let Err(violation) = net.scope.authorize_target(&endpoint) {
                    pending.remove(position);
                    let finding = network_denied_finding(
                        targets[index].id.clone(),
                        &format!("network target denied before attempt: {violation}"),
                    );
                    finalize_with_fallback(index, finding, &mut states, &mut results);
                    continue;
                }

                let state =
                    endpoint_states
                        .entry(endpoint.clone())
                        .or_insert_with(|| EndpointState {
                            active: false,
                            next_allowed: now,
                            open: false,
                        });
                if state.open {
                    pending.remove(position);
                    let finding = circuit_breaker_finding(targets[index].id.clone());
                    finalize_with_fallback(index, finding, &mut states, &mut results);
                    continue;
                }
                if state.active {
                    position += 1;
                    continue;
                }
                if state.next_allowed > now {
                    next_wake = Some(match next_wake {
                        Some(existing) => existing.min(state.next_allowed),
                        None => state.next_allowed,
                    });
                    position += 1;
                    continue;
                }

                let credential =
                    match next_credential_for(index, credential_source.as_ref(), &mut states) {
                        CredentialAvailability::Attempt(credential) => credential,
                        CredentialAvailability::Exhausted => {
                            pending.remove(position);
                            finalize_exhausted(index, targets, &mut states, &mut results);
                            continue;
                        }
                        CredentialAvailability::Error(message) => {
                            pending.remove(position);
                            let finding =
                                credential_error_finding(targets[index].id.clone(), &message);
                            finalize_with_fallback(index, finding, &mut states, &mut results);
                            continue;
                        }
                    };

                pending.remove(position);
                if let Some(state) = endpoint_states.get_mut(&endpoint) {
                    state.active = true;
                    state.next_allowed = now.checked_add(min_interval).unwrap_or(now);
                }
                launch_target_attempt(
                    run_id,
                    &adapter,
                    context,
                    targets,
                    index,
                    budget.attempt_timeout(),
                    credential,
                    &run_token,
                    sink,
                    &mut join_set,
                    &mut task_indices,
                    &mut states,
                    &mut in_flight_credentials,
                );
                attempts_launched += 1;
            }
        }

        if join_set.is_empty() {
            if termination.is_some() || pending.is_empty() {
                break;
            }
            if let Some(wake) = next_wake {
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
                    () = sleep_until(wake) => {}
                }
                continue;
            }
            // No task is active and nothing is launchable; avoid busy looping.
            break;
        }

        if termination.is_some() {
            // No new attempts are launched; drain interrupted tasks. Their
            // futures observe cancellation promptly, so draining is bounded.
            if let Some(joined) = join_set.join_next().await {
                process_joined(
                    joined,
                    targets,
                    network,
                    &mut task_indices,
                    &mut endpoint_states,
                    &mut pending,
                    &mut states,
                    &mut results,
                    &mut in_flight_credentials,
                    &mut discovered,
                    has_credential_source,
                    continue_after_found,
                );
            }
        } else {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let launch_wait = next_wake.filter(|wake| *wake > Instant::now());
            tokio::select! {
                biased;
                () = run_token.cancelled() => {
                    termination = Some(Termination::Cancelled);
                }
                () = tokio::time::sleep(remaining) => {
                    termination = Some(Termination::TimedOut);
                    run_token.cancel();
                }
                () = async {
                    match launch_wait {
                        Some(wake) => sleep_until(wake).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {}
                joined = join_set.join_next() => {
                    if let Some(joined) = joined {
                        process_joined(
                            joined,
                            targets,
                            network,
                            &mut task_indices,
                            &mut endpoint_states,
                            &mut pending,
                            &mut states,
                            &mut results,
                            &mut in_flight_credentials,
                            &mut discovered,
                            has_credential_source,
                            continue_after_found,
                        );
                    }
                }
            }
        }
    }

    let termination = termination.unwrap_or(Termination::Completed);

    for index in 0..targets.len() {
        if results[index].is_none() {
            states[index].pending_event = None;
            let finding = if let Some(passed) = states[index].passed.clone() {
                passed
            } else {
                let (outcome, category, detail) = match (termination, states[index].started) {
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
                AuditFinding {
                    target: targets[index].id.clone(),
                    outcome,
                    error_category: Some(category),
                    detail: detail.to_owned(),
                }
            };
            results[index] = Some(finding);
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
        emit_attempt_finished(run_id, finding.target.clone(), finding, sink);
    }

    AttemptsOutcome {
        findings,
        termination,
        discovered,
    }
}

fn source_is_exhausted(
    index: usize,
    source: Option<&Arc<dyn CredentialSource>>,
    states: &mut [TargetState],
) -> bool {
    let Some(source) = source else {
        return true;
    };
    let state = &mut states[index];
    if state.cursor.is_none() {
        match source.cursor() {
            Ok(cursor) => state.cursor = Some(cursor),
            Err(_) => return false,
        }
    }
    matches!(
        state.cursor.as_mut().map(|cursor| cursor.next_credential()),
        Some(Ok(None))
    )
}

fn next_credential_for(
    index: usize,
    source: Option<&Arc<dyn CredentialSource>>,
    states: &mut [TargetState],
) -> CredentialAvailability {
    let Some(source) = source else {
        return CredentialAvailability::Attempt(None);
    };
    let state = &mut states[index];
    if state.cursor.is_none() {
        match source.cursor() {
            Ok(cursor) => state.cursor = Some(cursor),
            Err(error) => return CredentialAvailability::Error(error.to_string()),
        }
    }
    let Some(cursor) = state.cursor.as_mut() else {
        return CredentialAvailability::Error("credential cursor unavailable".to_owned());
    };
    match cursor.next_credential() {
        Ok(Some(credential)) => CredentialAvailability::Attempt(Some(credential)),
        Ok(None) => CredentialAvailability::Exhausted,
        Err(error) => CredentialAvailability::Error(error.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn launch_target_attempt(
    run_id: AuditRunId,
    adapter: &Arc<dyn ProtocolAdapter>,
    context: &ExecutionContext,
    targets: &[TargetDescriptor],
    index: usize,
    attempt_timeout: Duration,
    credential: Option<Credential>,
    run_token: &CancellationToken,
    sink: &dyn EventSink,
    join_set: &mut JoinSet<(usize, AttemptCompletion)>,
    task_indices: &mut HashMap<Id, usize>,
    states: &mut [TargetState],
    in_flight_credentials: &mut [Option<Credential>],
) {
    let target = &targets[index];
    if let Some(previous) = states[index].pending_event.take() {
        emit_attempt_finished(run_id, target.id.clone(), &previous, sink);
    }
    states[index].started = true;
    states[index].in_flight = true;
    in_flight_credentials[index] = credential.clone();

    let started_event = AuditEvent::new(
        run_id,
        Component::Engine,
        EventKind::AttemptStarted,
        ExecutionStatus::Running,
    )
    .with_target(target.id.clone())
    .with_metadata([("label", target.label.as_str())]);
    sink.emit(&started_event);

    let task_adapter = Arc::clone(adapter);
    let task_context = context.clone();
    let task_token = run_token.clone();
    let request = CheckRequest {
        target: target.id.clone(),
        options: target.options.clone(),
        credential,
    };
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

#[allow(clippy::too_many_arguments)]
fn process_joined(
    joined: Result<(usize, AttemptCompletion), JoinError>,
    targets: &[TargetDescriptor],
    network: Option<NetworkExecution<'_>>,
    task_indices: &mut HashMap<Id, usize>,
    endpoint_states: &mut HashMap<NetworkTarget, EndpointState>,
    pending: &mut VecDeque<usize>,
    states: &mut [TargetState],
    results: &mut [Option<AuditFinding>],
    in_flight_credentials: &mut [Option<Credential>],
    discovered: &mut [Vec<Credential>],
    has_credential_source: bool,
    continue_after_found: bool,
) {
    let Some((index, maybe_finding)) = record_join_result(joined, task_indices, targets) else {
        return;
    };
    let credential = in_flight_credentials[index].take();
    states[index].in_flight = false;
    release_endpoint(index, network, endpoint_states);

    let Some(finding) = maybe_finding else {
        return;
    };

    if finding.outcome == CheckOutcome::Passed {
        if let Some(credential) = credential {
            discovered[index].push(credential);
        }
        if continue_after_found && has_credential_source {
            if states[index].passed.is_none() {
                states[index].passed = Some(finding.clone());
            }
            states[index].pending_event = Some(finding);
            pending.push_back(index);
            return;
        }
        finalize_with_fallback(index, finding, states, results);
        return;
    }

    if finding.outcome == CheckOutcome::Failed && finding.error_category.is_none() {
        if has_credential_source {
            states[index].last_failure = Some(finding.clone());
            states[index].pending_event = Some(finding);
            pending.push_back(index);
            return;
        }
        finalize_with_fallback(index, finding, states, results);
        return;
    }

    let rate_limited = finding.error_category == Some(ErrorCategory::RateLimited);
    finalize_with_fallback(index, finding, states, results);
    if rate_limited {
        open_breaker(
            index,
            network,
            endpoint_states,
            pending,
            targets,
            states,
            results,
        );
    }
}

fn finalize_with_fallback(
    index: usize,
    fallback: AuditFinding,
    states: &mut [TargetState],
    results: &mut [Option<AuditFinding>],
) {
    let finding = states[index].passed.clone().unwrap_or(fallback);
    states[index].pending_event = None;
    results[index] = Some(finding);
}

fn finalize_exhausted(
    index: usize,
    targets: &[TargetDescriptor],
    states: &mut [TargetState],
    results: &mut [Option<AuditFinding>],
) {
    let fallback = states[index].last_failure.clone().unwrap_or_else(|| {
        credential_error_finding(
            targets[index].id.clone(),
            "credential source produced no credentials",
        )
    });
    finalize_with_fallback(index, fallback, states, results);
}

fn finalize_budget_exhausted(
    index: usize,
    targets: &[TargetDescriptor],
    states: &mut [TargetState],
    results: &mut [Option<AuditFinding>],
) {
    let fallback = AuditFinding {
        target: targets[index].id.clone(),
        outcome: CheckOutcome::Skipped,
        error_category: Some(ErrorCategory::BudgetExhausted),
        detail: "attempt budget exhausted before all credentials were tried".to_owned(),
    };
    finalize_with_fallback(index, fallback, states, results);
}

fn credential_error_finding(target: TargetId, message: &str) -> AuditFinding {
    AuditFinding {
        target,
        outcome: CheckOutcome::Skipped,
        error_category: Some(ErrorCategory::Configuration),
        detail: sanitize_text(&format!("credential source error: {message}")),
    }
}

fn release_endpoint(
    index: usize,
    network: Option<NetworkExecution<'_>>,
    endpoint_states: &mut HashMap<NetworkTarget, EndpointState>,
) {
    let Some(net) = network else {
        return;
    };
    let Some(endpoint) = net.endpoints.get(index) else {
        return;
    };
    if let Some(state) = endpoint_states.get_mut(endpoint) {
        state.active = false;
    }
}

#[allow(clippy::too_many_arguments)]
fn open_breaker(
    current_index: usize,
    network: Option<NetworkExecution<'_>>,
    endpoint_states: &mut HashMap<NetworkTarget, EndpointState>,
    pending: &mut VecDeque<usize>,
    targets: &[TargetDescriptor],
    states: &mut [TargetState],
    results: &mut [Option<AuditFinding>],
) {
    let Some(net) = network else {
        return;
    };
    let Some(endpoint) = net.endpoints.get(current_index) else {
        return;
    };
    if let Some(state) = endpoint_states.get_mut(endpoint) {
        state.open = true;
    }
    let mut position = 0;
    while position < pending.len() {
        let candidate = pending[position];
        if net.endpoints.get(candidate) == Some(endpoint) {
            pending.remove(position);
            let fallback = circuit_breaker_finding(targets[candidate].id.clone());
            finalize_with_fallback(candidate, fallback, states, results);
        } else {
            position += 1;
        }
    }
}

fn network_denied_finding(target: TargetId, detail: &str) -> AuditFinding {
    AuditFinding {
        target,
        outcome: CheckOutcome::Skipped,
        error_category: Some(ErrorCategory::PolicyDenied),
        detail: detail.to_owned(),
    }
}

fn circuit_breaker_finding(target: TargetId) -> AuditFinding {
    AuditFinding {
        target,
        outcome: CheckOutcome::Skipped,
        error_category: Some(ErrorCategory::RateLimited),
        detail: "circuit breaker stopped further attempts for this target after a rate-limit/lockout response"
            .to_owned(),
    }
}

fn emit_attempt_finished(
    run_id: AuditRunId,
    target: TargetId,
    finding: &AuditFinding,
    sink: &dyn EventSink,
) {
    let mut finished_event = AuditEvent::new(
        run_id,
        Component::Adapter,
        EventKind::AttemptFinished,
        ExecutionStatus::Running,
    )
    .with_target(target)
    .with_outcome(finding.outcome)
    .with_metadata([("detail", finding.detail.as_str())]);
    if let Some(category) = finding.error_category {
        finished_event = finished_event.with_error_category(category);
    }
    sink.emit(&finished_event);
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
) -> Option<(usize, Option<AuditFinding>)> {
    match joined {
        Ok((index, AttemptCompletion::Finished(finding))) => {
            task_indices.retain(|_, value| *value != index);
            Some((index, Some(finding)))
        }
        Ok((index, AttemptCompletion::Interrupted)) => {
            task_indices.retain(|_, value| *value != index);
            Some((index, None))
        }
        Err(join_error) => {
            if let Some(index) = task_indices.remove(&join_error.id()) {
                let response = CheckResponse::Error(AdapterError::internal(format!(
                    "adapter task failed: {join_error}"
                )));
                Some((
                    index,
                    Some(AuditFinding::from_adapter_response(
                        targets[index].id.clone(),
                        &response,
                    )),
                ))
            } else {
                None
            }
        }
    }
}
