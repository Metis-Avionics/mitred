
===== variant 0 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 1 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 2 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 3 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 4 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 5 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 6 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 7 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 8 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 9 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 10 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 11 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 12 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 13 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 14 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 15 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 16 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 17 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 18 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 19 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 20 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 21 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 22 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 23 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 24 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 25 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 26 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 27 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 28 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 29 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 30 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 31 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 32 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 33 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 34 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 35 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 36 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 37 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 38 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 39 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 40 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 41 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 42 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 43 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 44 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 45 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 46 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 47 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 48 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 49 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 50 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 51 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 52 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 53 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 54 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 55 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 56 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 57 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 58 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 59 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 60 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 61 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 62 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 63 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 64 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 65 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 66 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 67 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 68 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 69 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 70 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 71 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 72 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 73 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 74 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 75 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 76 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 77 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 78 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 79 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 80 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 81 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 82 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 83 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 84 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 85 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 86 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 87 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 88 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 89 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 90 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 91 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 92 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 93 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 94 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 95 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 96 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 97 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 98 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 99 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 100 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 101 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 102 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 103 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 104 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 105 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 106 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 107 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 108 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 109 =====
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

===== variant 110 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# arc-remote-signer (v1): any network-adjacent caller can obtain validator signatures on arbitrary messages

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 111 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 112 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 113 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 114 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 115 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: unlike H1 #3578199 (malachite buffering) and #3966160 (RPC tracer), this is the signer trust boundary; unlike the vendor's v2 fix in arc-node, the standalone v1 signer repo ships no watermark or caller auth.

===== variant 116 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

A caller who can reach the signer port can obtain signatures on arbitrary consensus messages, including conflicting votes at the same height/round (equivocation), risking consensus safety.

E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

Severity justification: requested tier reflects potential, not demonstrated mainnet exploitation (local harness only).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 117 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Unauthenticated signing oracle in Arc remote signer v1 gRPC service

E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.

Misuse of the remote signer undermines the validator-set trust assumption the enclave design is meant to protect.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: no CVE/GHSA names this issue; it is a protocol-design gap in the v1 signer surface.

===== variant 118 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Remote signer signs arbitrary bytes with no caller authentication (production config, TLS off)

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.

Severity justification: impact is consensus-relevant because signed messages are consensus votes/proposals.

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.

===== variant 119 =====
DRY RUN — NOT SUBMITTED — GATE VERDICT UNCHANGED (candidate INFEASIBLE)

# Validator key misuse: v1 signer has no signing authorisation or double-sign protection

E2 internal/app/service/signer/v1/signer.go Service.Sign: checks only nil/empty message and ready state; forwards any message to the enclave.
E5 internal/app/public/public.go: server built with optional TLS only; no auth interceptor registered.
E3 internal/enclave/service/enclave/enclave.go SignMessage: signs req.Message with the installed key; no watermark or conflict check.
E4 configs/app.production.yaml: public.server.host=0.0.0.0 port=10340, tls.enabled=false, clientAuth.enabled=false.
E1 proto/arc/signer/v1/signer.proto: SignRequest carries only `bytes message` — no kind/height/round/replica, no caller identity.
E6 arc-node CHANGELOG v0.9.0: v2 protocol adds kind/height/round + watermark; client notes v1 fallback 'would bypass the watermark entirely'.

The validator's signing key can be used by anyone with network reachability to the signer, without proving identity.

Steps (local harness, loopback only): 1) build signer service with a test key; 2) call Sign with two conflicting arbitrary messages and no credentials; 3) both signatures verify against the validator public key. Control: empty message and uninitialised service are rejected — those are the only checks.

Severity justification: Tier A High-Critical class — direct validator-key misuse with constrained precondition (network reachability to the signer port).

Differentiation: related vendor work exists (arc-node v0.9.0 v2 watermark) but does not change the standalone signer's v1 behaviour.
