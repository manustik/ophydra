//! Micro-benchmarks for core domain hot paths.
#![allow(missing_docs)] // Criterion macros generate public harness items.

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use ophydra_core::errors::{AdapterError, ErrorCategory};
use ophydra_core::ids::{AdapterId, TargetId};
use ophydra_core::models::{
    AdapterOptions, AuditFinding, AuditPlan, CheckOutcome, ExecutionBudget, ExecutionMode,
    TargetDescriptor, TargetLabel,
};
use ophydra_core::policy::ScopePolicy;
use ophydra_core::redaction::{sanitize_metadata, sanitize_text};
use ophydra_core::state::{ExecutionStatus, StateTracker};
use ophydra_core::traits::CheckResponse;

fn budget(max_attempts: u32) -> ExecutionBudget {
    ExecutionBudget::new(
        max_attempts,
        8,
        Duration::from_millis(50),
        Duration::from_secs(5),
    )
    .expect("valid benchmark budget")
}

fn plan(target_count: u8) -> AuditPlan {
    let targets = (0..target_count)
        .map(|index| TargetDescriptor {
            id: TargetId::new(format!("lab-{index}")).expect("valid benchmark target id"),
            label: TargetLabel::new(format!("Synthetic benchmark target {index}"))
                .expect("valid benchmark label"),
            options: AdapterOptions::empty(),
        })
        .collect();
    AuditPlan::new(
        AdapterId::new("simulator").expect("valid benchmark adapter id"),
        targets,
    )
}

fn bench_redaction(c: &mut Criterion) {
    let short = "login failed for synthetic user";
    let sanitized_sample = "request failed password=hunter2 token: abc123 url=postgres://admin:secret@db.internal/app ".repeat(6);
    let url_sample = "cannot reach https://user:pass@example.invalid/path?token=abc";

    c.bench_function("sanitize_text/short", |b| {
        b.iter(|| sanitize_text(black_box(short)));
    });
    c.bench_function("sanitize_text/long_assignments", |b| {
        b.iter(|| sanitize_text(black_box(&sanitized_sample)));
    });
    c.bench_function("sanitize_text/url_userinfo", |b| {
        b.iter(|| sanitize_text(black_box(url_sample)));
    });
    c.bench_function("sanitize_metadata/3_entries", |b| {
        b.iter(|| {
            sanitize_metadata([
                ("target", "lab-accepted"),
                ("detail", "failed with token=abc"),
                ("password", "hunter2"),
            ])
        });
    });
}

fn bench_policy(c: &mut Criterion) {
    for (label, count) in [("100_targets", 100u8), ("250_targets", 250u8)] {
        let plan = plan(count);
        let policy = ScopePolicy::new(
            ExecutionMode::Laboratory,
            budget(u32::from(count)),
            plan.targets.iter().map(|target| target.id.clone()),
        );
        c.bench_function(&format!("policy_authorize/{label}"), |b| {
            b.iter(|| policy.authorize(black_box(&plan)));
        });
    }
}

fn bench_classification(c: &mut Criterion) {
    let target = TargetId::new("lab-target").expect("valid benchmark target id");
    let error_response = CheckResponse::Error(AdapterError::new(
        ErrorCategory::Protocol,
        "password=leak malformed response",
    ));
    let outcome_response =
        CheckResponse::outcome(CheckOutcome::Passed, "accepted synthetic identity");

    c.bench_function("finding/from_error_response", |b| {
        b.iter(|| AuditFinding::from_adapter_response(target.clone(), black_box(&error_response)));
    });
    c.bench_function("finding/from_outcome_response", |b| {
        b.iter(|| {
            AuditFinding::from_adapter_response(target.clone(), black_box(&outcome_response))
        });
    });
}

fn bench_state(c: &mut Criterion) {
    c.bench_function("state_tracker/valid_lifecycle", |b| {
        b.iter(|| {
            let mut tracker = StateTracker::new();
            let _ = tracker.transition(ExecutionStatus::Validating);
            let _ = tracker.transition(ExecutionStatus::Running);
            let _ = tracker.transition(ExecutionStatus::Completed);
            tracker.current()
        });
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(30)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(1));
    targets = bench_redaction, bench_policy, bench_classification, bench_state
}
criterion_main!(benches);
