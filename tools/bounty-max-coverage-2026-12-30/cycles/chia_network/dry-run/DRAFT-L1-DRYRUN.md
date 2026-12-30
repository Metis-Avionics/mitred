# DRY RUN — DRY RUN — DRY RUN — NOT FOR SUBMISSION — GATE VERDICT UNCHANGED: INFEASIBLE
# Candidate L1 was killed at Gate D (DUPLICATE: CVE-2026-3192 / CVE-2026-3193 / CVE-2026-3194)
# and Gate C (by-design / engineering observation). This document exists ONLY to demonstrate
# the report-variant Monte Carlo + Matchgorithm selection machinery. Leo submits — and this
# one must never be submitted. Watermark per Leo's dry-run rule.

## Winning variant (id 6 of 64; selected by exact argmax over the feasible variant set after theLiGI rank() + graph-primitive rerank)

Title: RPC authentication relies on operator host security (mTLS + localhost by default)

Impact, stated plainly: in the default configuration there is no unauthenticated path to wallet RPC; risk appears only if an operator rebinds RPC and issues CA certificates.

Structure: Summary > Evidence > Prior-art differentiation > Defence in place > Request

Severity: none claimed; this is a boundary documentation note.

EVIDENCE (fixed, identical in every variant): chia-blockchain HEAD 1318d9c8a7a6129fd0d871da2bd7e4b0b34f0a22. chia/server/server.py:70,99 sets ssl_context.verify_mode = ssl.CERT_REQUIRED for RPC and daemon servers (mTLS, private CA). Default self_hostname is localhost (chia/util/initial-config.yaml:5). Prior reports of this class: CVE-2026-3192, CVE-2026-3193/GHSA-4g2q-86h2-35w4, CVE-2026-3194; vendor response on record: 'This is by design. The user is responsible for host security.'

# DRY RUN — END. Gate verdict stands: INFEASIBLE (duplicate + not a confirmed security issue).
