//! Fixture cycle: one bounded `mitred.run_cycle` against a fixture
//! repo, driven through the real signed gateway, with ML-DSA-signed
//! DAG receipts verified end-to-end (January wiring spec steps
//! 16–17, fixture scope).
//!
//! The fixture repo is a temp directory with three small files; the
//! cycle's target is its path. Stage executors inside the DAG are
//! the receipt-chain engine's deterministic stage digests (the
//! stage-crate mapping of spec step 8 is separate wiring, not
//! claimed here) — what this test proves is the production chain:
//! signed one-tool call → allowlist (RunCycle only) → DAG execution
//! → human-gate pause/resume on ML-DSA approval tokens → v2 receipts
//! whose ML-DSA signatures and predecessor linkage verify
//! independently, plus cycle-2 chaining onto cycle-1's terminal.

use mitred_agent::{
    AGENT_ALLOWLIST, AgentGateway, DagCycleExecutor, RunCycleArgs, SignedToolCall, ToolArgs,
    ToolKind, ToolResult, fixture_executor, generate_identity,
};
use mitred_dag_receipts::{Ctx, DAG};
use std::fs;
use std::path::PathBuf;

fn fixture_repo() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mitred-run-cycle-fixture-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("fixture dirs");
    fs::write(dir.join("Cargo.toml"), "[package]\nname = \"fixture\"\n").unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    fs::write(dir.join("README.md"), "# fixture repo\n").unwrap();
    dir
}

struct Harness {
    gateway: AgentGateway<DagCycleExecutor>,
    agent: daf_crypto::Keyring,
    nonce: u64,
}

impl Harness {
    fn new(target: &str) -> Self {
        let agent = generate_identity("agent-fixture").expect("agent identity");
        let executor = fixture_executor("tenant-fixture", "agent-fixture", "policy-fixture")
            .expect("fixture executor");
        let mut gateway = AgentGateway::new("mitred-gateway", executor).expect("gateway");
        gateway
            .register_agent(
                "agent-fixture",
                agent.verifying_key_bytes().to_vec(),
                AGENT_ALLOWLIST,
            )
            .expect("register agent");
        let _ = target;
        Self {
            gateway,
            agent,
            nonce: 0,
        }
    }

    fn call(&mut self, args: RunCycleArgs, now: u64) -> Result<ToolResult, mitred_agent::Refusal> {
        self.nonce += 1;
        let mut call = SignedToolCall {
            agent_id: "agent-fixture".to_string(),
            tool: ToolKind::RunCycle,
            args: ToolArgs::RunCycle(args),
            nonce: format!("nonce-{}", self.nonce),
            issued_at: now,
            expires_at: now + 120,
            approval: None,
            signature: None,
        };
        call.sign_with(&self.agent).expect("sign call");
        self.gateway.execute(&call, now)
    }

    fn run_full_cycle(&mut self, target: &str, now: u64) -> (u64, String) {
        let mut result = self
            .call(
                RunCycleArgs {
                    target: target.to_string(),
                    cycle_hint: None,
                    approval_token: None,
                    resume_gate: None,
                },
                now,
            )
            .expect("cycle call executes");
        loop {
            match result {
                ToolResult::RunCycle {
                    cycle,
                    status,
                    terminal_receipt,
                    approval_token,
                    ..
                } => {
                    if status == "complete" {
                        return (cycle, terminal_receipt.expect("terminal receipt"));
                    }
                    assert!(
                        status.starts_with("paused_human_gate:"),
                        "unexpected status {status}"
                    );
                    result = self
                        .call(
                            RunCycleArgs {
                                target: target.to_string(),
                                cycle_hint: Some(cycle),
                                approval_token: Some(approval_token.expect("gate token")),
                                resume_gate: None,
                            },
                            now,
                        )
                        .expect("resume executes");
                }
                other => panic!("unexpected tool result: {other:?}"),
            }
        }
    }
}

#[test]
fn fixture_cycle_completes_with_mldsa_signed_receipts_verified_end_to_end() {
    let repo = fixture_repo();
    let target = repo.to_string_lossy().to_string();
    let mut h = Harness::new(&target);

    let (cycle, terminal) = h.run_full_cycle(&target, 1_000);
    assert_eq!(cycle, 1);

    // End-to-end verification: every stage receipt exists, is v2,
    // verifies under ML-DSA, and links to its predecessors' hashes.
    let executor = h.gateway_executor();
    let ctx: Ctx = (
        "tenant-fixture".to_string(),
        "agent-fixture".to_string(),
        target.clone(),
    );
    for (stage, preds) in DAG {
        let r = executor
            .dag()
            .receipt(&ctx, 1, stage)
            .unwrap_or_else(|| panic!("missing receipt for {stage}"));
        assert_eq!(r.version, mitred_dag_receipts::RECEIPT_FORMAT_VERSION);
        assert!(
            executor.verify_receipt(r).expect("verify runs"),
            "ML-DSA signature must verify for {stage}"
        );
        let expected: Vec<String> = preds
            .iter()
            .map(|p| executor.dag().receipt(&ctx, 1, p).unwrap().hash())
            .collect();
        assert_eq!(r.predecessors, expected, "predecessor linkage for {stage}");
    }
    let submit = executor.dag().receipt(&ctx, 1, "submit").unwrap();
    assert_eq!(submit.hash(), terminal);

    // Tampering with any receipt breaks its signature.
    let mut forged = submit.clone();
    forged.evidence_hash = "forged".to_string();
    assert!(
        !executor.verify_receipt(&forged).expect("verify runs"),
        "tampered receipt must not verify"
    );

    // Cycle 2 chains onto cycle 1's terminal hash at scope.
    let (cycle2, _) = h.run_full_cycle(&target, 2_000);
    assert_eq!(cycle2, 2);
    let executor = h.gateway_executor();
    let scope2 = executor.dag().receipt(&ctx, 2, "scope").unwrap();
    assert_eq!(scope2.previous_terminal_hash, terminal);

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn stage_tools_are_not_agent_callable_under_the_one_tool_allowlist() {
    let repo = fixture_repo();
    let target = repo.to_string_lossy().to_string();
    let mut h = Harness::new(&target);
    // The agent is allowlisted for RunCycle only: a correctly signed
    // direct stage call is refused at the allowlist gate.
    let mut call = SignedToolCall {
        agent_id: "agent-fixture".to_string(),
        tool: ToolKind::Scan,
        args: ToolArgs::Scan(mitred_agent::ScanArgs {
            target: target.clone(),
            mode: mitred_agent::ScanMode::Passive,
        }),
        nonce: "nonce-stage".to_string(),
        issued_at: 1_000,
        expires_at: 1_120,
        approval: None,
        signature: None,
    };
    call.sign_with(&h.agent).expect("sign");
    let err = h.gateway.execute(&call, 1_000).unwrap_err();
    assert_eq!(err, mitred_agent::Refusal::NotAllowlisted);
    let _ = fs::remove_dir_all(&repo);
}

impl Harness {
    fn gateway_executor(&self) -> &DagCycleExecutor {
        self.gateway.executor()
    }
}
