//! Unhappy-path battery (2026-12-19): concurrency + soak for the
//! signed agent gateway. Loom is not in the lockfile and the only
//! shared-mutable surface is `Arc<Mutex<AgentGateway>>` (the
//! daf-adapter shape), so the warranted check is a real-thread
//! replay race: N threads submit the SAME signed call; exactly one
//! executes, the rest refuse as replays, and the audit chain still
//! verifies. Soak: bounded in-gate rounds, scalable via
//! MITRED_SOAK_ROUNDS for a longer local run (scripts/ci-battery.sh
//! `unhappy` scope). See docs/unhappy-path.md.

use mitred_agent::{
    AgentGateway, AnalyseArgs, FixtureExecutor, Refusal, SignedToolCall, ToolArgs, ToolKind,
    generate_identity,
};
use std::sync::{Arc, Mutex};

const NOW: u64 = 1_800_000_000;

fn harness() -> (AgentGateway<FixtureExecutor>, daf_crypto::Keyring) {
    let agent = generate_identity("agent-1").expect("agent identity");
    let mut gateway =
        AgentGateway::new("mitred-gateway", FixtureExecutor::default()).expect("gateway");
    gateway
        .register_agent(
            "agent-1",
            agent.verifying_key_bytes().to_vec(),
            [ToolKind::Analyse],
        )
        .expect("register agent");
    (gateway, agent)
}

fn signed_call(agent: &daf_crypto::Keyring, nonce: &str) -> SignedToolCall {
    let mut call = SignedToolCall {
        agent_id: "agent-1".to_string(),
        tool: ToolKind::Analyse,
        args: ToolArgs::Analyse(AnalyseArgs {
            finding_ids: vec!["fixture-finding-1".into()],
        }),
        nonce: nonce.to_string(),
        issued_at: NOW,
        expires_at: NOW + 60,
        approval: None,
        signature: None,
    };
    call.sign_with(agent).expect("sign");
    call
}

#[test]
fn concurrent_replay_race_executes_exactly_once() {
    let (gateway, agent) = harness();
    let gateway = Arc::new(Mutex::new(gateway));
    let call = Arc::new(signed_call(&agent, "n-race"));
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let gateway = Arc::clone(&gateway);
            let call = Arc::clone(&call);
            std::thread::spawn(move || {
                gateway
                    .lock()
                    .expect("gateway lock")
                    .execute(&call, NOW)
                    .map(|_| ())
            })
        })
        .collect();
    let results: Vec<_> = threads
        .into_iter()
        .map(|t| t.join().expect("thread"))
        .collect();
    let executed = results.iter().filter(|r| r.is_ok()).count();
    let replayed = results
        .iter()
        .filter(|r| **r == Err(Refusal::Replayed))
        .count();
    assert_eq!(executed, 1, "exactly one racer may execute: {results:?}");
    assert_eq!(replayed, 15, "every other racer is a replay refusal");
    let gateway = gateway.lock().expect("gateway lock");
    gateway.audit().verify().expect("audit chain verifies");
}

#[test]
fn gateway_soak_distinct_nonces_then_every_replay_refused() {
    let rounds: usize = std::env::var("MITRED_SOAK_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);
    let (mut gateway, agent) = harness();
    for i in 0..rounds {
        let call = signed_call(&agent, &format!("n-soak-{i}"));
        gateway
            .execute(&call, NOW)
            .expect("distinct nonce executes");
        assert_eq!(
            gateway.execute(&call, NOW),
            Err(Refusal::Replayed),
            "immediate replay of round {i} must refuse"
        );
    }
    gateway
        .audit()
        .verify()
        .expect("audit chain verifies after soak");
}
