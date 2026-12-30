DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.
