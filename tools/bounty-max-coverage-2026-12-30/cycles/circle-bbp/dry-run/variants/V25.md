> **DRY RUN — NEVER SUBMITTED.** Demonstration artefact only: candidate SUI-1 is GATED OUT (Gate C kill stands, privileged-by-design engineering observation). This text proves variant-ranking machinery; it is not a live draft and must never be submitted or presented as one.

# stablecoin-sui treasury.move: controller can set and increment its own mint allowance (master-minter-gated role)

Variant: V25 · seed 20261230 · dims title=0 impact=0 severity=0 structure=1 evidence_order=2
## Summary
Candidate SUI-1 concerns mint-allowance configuration in stablecoin-sui `treasury.move`: the controller role can set and increment its own MintCap allowance. All facts are in the fixed evidence block below; presentation varies, facts do not.

## Evidence
Evidence at a glance (order varies by variant): caller check -> code location -> role assignment.

## Fixed evidence (identical in every variant)
- Location: `packages/stablecoin/sources/treasury.move` in stablecoin-sui — `configure_minter` (entry) sets the caller's MintCap allowance to an arbitrary `new_allowance`; `increment_mint_allowance` increases it without an upper bound.
- Caller check in both functions: `is_controller(ctx.sender())`.
- The controller role is master-minter-gated: `configure_controller` / `configure_new_controller` assert `master_minter == sender`; only the master minter can assign the controller role.
- `mint` checks `is_authorized_mint_cap`, allowance >= amount, pause state, and blocklist status of sender and recipient.
- HONEST GATE C CAVEAT (must not be softened, omitted or inflated): the role that can set or increment its own mint allowance is master-minter-gated — this candidate is privileged-by-design, was killed at Gate C as an engineering observation, and is NOT a confirmed security vulnerability.
- Gate D: matched against KVM-01..KVM-11 in the Circle known-vulnerability map — no match, NON-DUPLICATE (preliminary). Gate D is not the kill gate.
- Reproduction: NOT attempted — clone content failed a runtime execution-risk check; the Gate C kill rests on code reading.
- Framework mapping considered and rejected on the controller check: CWE-862 / CWE-863.


## Impact statement
If the master minter assigns the controller role, that controller can raise its own allowance without a further master-minter action and then mint up to the raised allowance, subject to the pause and blocklist checks in `mint`.

## Severity justification
No severity is claimed for submission: the behaviour sits inside a privileged role, so the honest classification is an engineering observation, not a severity-rated vulnerability.

## Gate status
Gate C: KILLED — engineering observation, privileged-by-design. Gate D: NON-DUPLICATE (preliminary), not the kill gate. Candidate-level feasibility: INFEASIBLE as a submission (Gate C hard constraint).

> **DRY RUN — NEVER SUBMITTED.** Demonstration artefact only: candidate SUI-1 is GATED OUT (Gate C kill stands, privileged-by-design engineering observation). This text proves variant-ranking machinery; it is not a live draft and must never be submitted or presented as one.
