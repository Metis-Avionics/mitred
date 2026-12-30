#!/usr/bin/env python3
"""Lane 2 named-case tests for the fixed checker (B4/B5/B9).
Run: python3 -m unittest discover -s tests -v   (scope: lane2-policy package)
Direct evaluate() calls on synthetic fixture repos — no subprocess, no network.
"""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

LANE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LANE))
import attestation as att_mod  # noqa: E402
import policy_check as pc  # noqa: E402

SPEC = pc.load_toml(LANE / "rerun/spec/org-baseline.spec.toml")
CLEAN_RS = (LANE / "fixtures/fx-pot-1-clean/src/lib.rs").read_text()


def make_repo(tmp: Path, rs: str = CLEAN_RS, version="0.1.0") -> Path:
    repo = tmp / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        f'[package]\nname = "t"\nversion = "{version}"\nedition = "2021"\n')
    (repo / "src" / "lib.rs").write_text(rs)
    return repo


def ev_for(repo: Path, name="t", **kw):
    ev = {"commit": "", "gates": [{"name": "g", "conclusion": "pass",
                                   "scope": "test scope", "source": "test"}],
          "policy_applies": False, "fail_closed_attested": True,
          "attestations": [att_mod.sign(name, repo, "test-signer")]}
    ev.update(kw)
    return ev


class Lane2Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.ledger = self.tmp / "ledger.jsonl"

    def run_ev(self, repo, ev, name="t"):
        # git_head is "" for non-git tmp repos; bind evidence commit check by
        # monkey-free route: ev_current requires head; use fixtures' real repo
        # for commit-bound cases, else pass head via git init in make_git_repo.
        return pc.evaluate(name, repo, SPEC, ev, self.ledger)


class TestPot10Legs(Lane2Case):
    def git_repo(self, rs=CLEAN_RS):
        import subprocess
        repo = make_repo(self.tmp, rs)
        for args in (["init", "-q"], ["config", "user.email", "t@t"],
                     ["config", "user.name", "t"], ["add", "-A"], ["commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        return repo, head

    def test_pot10_code_leg_fail_isolated(self):
        repo, head = self.git_repo(CLEAN_RS.replace("#![deny(warnings)]\n", ""))
        ev = ev_for(repo, commit=head)
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["pot-10c"]["status"], "FAIL")
        self.assertEqual(r["rules"]["pot-10e"]["status"], "PASS")
        self.assertEqual(r["rules"]["pot-10"]["status"], "FAIL")

    def test_pot10_evidence_leg_fail_isolated(self):
        repo, head = self.git_repo()
        ev = ev_for(repo, commit=head,
                    gates=[{"name": "g", "conclusion": "fail", "scope": "s", "source": "t"}])
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["pot-10c"]["status"], "PASS")
        self.assertEqual(r["rules"]["pot-10e"]["status"], "FAIL")
        self.assertEqual(r["rules"]["pot-10"]["status"], "FAIL")

    def test_pot10_original_masking_case_now_fails(self):
        # insights §3b FN: missing deny(warnings) AND no gate evidence read
        # UNPROVABLE on both old fixtures. Fixed checker: code leg FAILs.
        repo, head = self.git_repo(CLEAN_RS.replace("#![deny(warnings)]\n", ""))
        ev = ev_for(repo, commit="", gates=[])
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["pot-10c"]["status"], "FAIL")
        self.assertEqual(r["rules"]["pot-10e"]["status"], "UNPROVABLE")
        self.assertEqual(r["rules"]["pot-10"]["status"], "FAIL")


class TestMv3(Lane2Case):
    def seed(self, entries):
        self.ledger.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries))

    def test_mv3_bootstrap_pass_with_note(self):
        repo = make_repo(self.tmp)
        r = self.run_ev(repo, ev_for(repo))
        self.assertEqual(r["rules"]["mv-3"]["status"], "PASS")
        self.assertIn("bootstrap baseline set", r["rules"]["mv-3"]["detail"])

    def test_mv3_second_run_within_window_pass(self):
        repo = make_repo(self.tmp)
        self.seed([harness_entry("t", "abc1234", datetime.now(timezone.utc) - timedelta(days=10))])
        r = self.run_ev(repo, ev_for(repo))
        self.assertEqual(r["rules"]["mv-3"]["status"], "PASS")
        self.assertIn("inside cadence window", r["rules"]["mv-3"]["detail"])

    def test_mv3_stale_fail(self):
        repo = make_repo(self.tmp)
        self.seed([harness_entry("t", "abc1234", datetime.now(timezone.utc) - timedelta(days=200))])
        r = self.run_ev(repo, ev_for(repo))
        self.assertEqual(r["rules"]["mv-3"]["status"], "FAIL")
        self.assertIn("STALE", r["rules"]["mv-3"]["detail"])


def harness_entry(repo, commit, ts):
    e = {"ts": ts.isoformat(), "repo": repo, "commit": commit,
         "checker_version": pc.CHECKER_VERSION, "verdict": "REFUSED", "blocking": [],
         "cost_centre": "leo-self-funded", "prev_ledger_hash": ""}
    e["entry_hash"] = pc.sha256(json.dumps(e, sort_keys=True).encode())
    return e


class TestPot6(Lane2Case):
    def test_pot6_valid_attestation_pass(self):
        repo = make_repo(self.tmp)
        r = self.run_ev(repo, ev_for(repo))
        self.assertEqual(r["rules"]["pot-6"]["status"], "PASS")

    def test_pot6_forged_fail(self):
        repo = make_repo(self.tmp)
        ev = ev_for(repo)
        ev["attestations"] = [att_mod.sign("t", repo, "s", key=b"wrong")]
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["pot-6"]["status"], "FAIL")

    def test_pot6_expired_fail(self):
        repo = make_repo(self.tmp)
        ev = ev_for(repo)
        ev["attestations"] = [att_mod.sign("t", repo, "s", days=-1)]
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["pot-6"]["status"], "FAIL")

    def test_pot6_missing_unprovable(self):
        repo = make_repo(self.tmp)
        ev = ev_for(repo)
        ev["attestations"] = []
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["pot-6"]["status"], "UNPROVABLE")

    def test_pot6_tree_tamper_breaks_hash_binding(self):
        repo = make_repo(self.tmp)
        ev = ev_for(repo)
        (repo / "src" / "lib.rs").write_text(CLEAN_RS + "\npub fn extra() {}\n")
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["pot-6"]["status"], "FAIL")


class TestStructuredPe(Lane2Case):
    def pol_ev(self, repo, pe2=None, pe5=None):
        pol = {"consistent": True, "suppression_allowed": False, "summary": "t"}
        if pe2 is not None:
            pol["pe2"] = pe2
        if pe5 is not None:
            pol["pe5"] = pe5
        return ev_for(repo, policy_applies=True, policy_records=pol)

    GOOD_PE2 = {"per_quantity_rates": {q: {"count": 1} for q in ("tp", "fp", "tn", "fn")},
                "label_counts": {"A": 4}, "corpus_total": 4,
                "privilege_context": {"recorded": True},
                "performance_context": {"recorded": True},
                "contexts_recorded_separately": True}
    GOOD_PE5 = {"corpus_version": "v8", "corpus_total": 4, "label_counts": {"A": 4},
                "settled_negatives": {"raw": 2, "deduped": 1}, "learner_state": "parked"}

    def test_pe2_structured_pass(self):
        repo = make_repo(self.tmp)
        r = self.run_ev(repo, self.pol_ev(repo, pe2=self.GOOD_PE2))
        self.assertEqual(r["rules"]["pe-2"]["status"], "PASS")

    def test_pe2_contexts_merged_fail(self):
        repo = make_repo(self.tmp)
        bad = dict(self.GOOD_PE2, contexts_recorded_separately=False)
        r = self.run_ev(repo, self.pol_ev(repo, pe2=bad))
        self.assertEqual(r["rules"]["pe-2"]["status"], "FAIL")

    def test_pe5_structured_pass(self):
        repo = make_repo(self.tmp)
        r = self.run_ev(repo, self.pol_ev(repo, pe5=self.GOOD_PE5))
        self.assertEqual(r["rules"]["pe-5"]["status"], "PASS")

    def test_pe5_deduped_gt_raw_fail(self):
        repo = make_repo(self.tmp)
        bad = dict(self.GOOD_PE5, settled_negatives={"raw": 1, "deduped": 3})
        r = self.run_ev(repo, self.pol_ev(repo, pe5=bad))
        self.assertEqual(r["rules"]["pe-5"]["status"], "FAIL")


class TestMv2Mv4(Lane2Case):
    def test_mv4_tampered_ledger_fail(self):
        repo = make_repo(self.tmp)
        e = harness_entry("t", "abc", datetime.now(timezone.utc))
        e["entry_hash"] = "0" * 64
        self.ledger.write_text(json.dumps(e, sort_keys=True) + "\n")
        r = self.run_ev(repo, ev_for(repo))
        self.assertEqual(r["rules"]["mv-4"]["status"], "FAIL")

    def test_mv2_mismatched_presented_cert_fail(self):
        repo = make_repo(self.tmp)
        ev = ev_for(repo, presented_certificate={
            "repo": "t", "commit": "deadbeef" + "0" * 32,
            "checker_version": pc.CHECKER_VERSION})
        r = self.run_ev(repo, ev)
        self.assertEqual(r["rules"]["mv-2"]["status"], "FAIL")


class TestHarnessTable(unittest.TestCase):
    def test_fixture_table_no_misclassification_no_unprovable_on_both(self):
        data = json.loads((LANE / "fixtures/results.json").read_text())
        self.assertEqual(len(data["rows"]), 21)
        for row in data["rows"]:
            self.assertEqual(row["classification"], "TP", row)
            self.assertEqual(row["clean_status"], "PASS", row)
            self.assertNotEqual(row["dirty_status"], "PASS", row)


if __name__ == "__main__":
    unittest.main(verbosity=2)
