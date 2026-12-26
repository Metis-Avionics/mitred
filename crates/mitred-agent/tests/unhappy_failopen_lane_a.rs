//! Lane A: mitred.submit must not bypass FindingPolicy validation.
use mitred_agent::{
    AgentGateway, FixtureExecutor, Refusal, SignedToolCall, SubmitArgs, SubmitMode, ToolArgs,
    ToolKind, generate_identity, mint_approval,
};

const NOW: u64 = 1_800_000_000;

#[test]
fn submit_without_registered_validated_finding_refuses_despite_approval() {
    let agent = generate_identity("agent-1").expect("agent");
    let approver = generate_identity("human-approver").expect("approver");
    let mut gateway =
        AgentGateway::new("mitred-gateway", FixtureExecutor::default()).expect("gateway");
    gateway
        .register_agent(
            "agent-1",
            agent.verifying_key_bytes().to_vec(),
            [ToolKind::Submit],
        )
        .expect("register agent");
    gateway
        .register_approver("human-approver", approver.verifying_key_bytes().to_vec())
        .expect("register approver");
    let args = ToolArgs::Submit(SubmitArgs {
        finding_id: "UNVALIDATED-1".into(),
        platform: "hackerone".into(),
        program: "prog".into(),
        mode: SubmitMode::Submit,
    });
    let token = mint_approval(&approver, "agent-1", &args, NOW + 120).expect("mint");
    let mut call = SignedToolCall {
        agent_id: "agent-1".into(),
        tool: ToolKind::Submit,
        args,
        nonce: "n-submit-1".into(),
        issued_at: NOW,
        expires_at: NOW + 60,
        approval: Some(token),
        signature: None,
    };
    call.sign_with(&agent).expect("sign");
    // No validated finding registered; approval alone must not submit,
    // with or without an ISO timestamp.
    assert!(matches!(
        gateway.execute_at(&call, NOW, "2026-12-25T09:00:00Z"),
        Err(Refusal::ValidationRequired(_))
    ));
    assert!(matches!(
        gateway.execute(&call, NOW),
        Err(Refusal::ValidationRequired(_))
    ));
}
