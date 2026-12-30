import copy, sys
sys.path.insert(0, "src")
from ci_trust import CiTrust, Refusal

NOW = 1_800_000_000
KEY = b"prototype-key-not-production"
SHA40 = "a" * 40

def claims(**kw):
    c = {"iss": "https://token.actions.githubusercontent.com", "aud": "mitred-ci",
         "sub": "repo:Metis-Avionics/mitred:ref:refs/heads/main",
         "repository": "Metis-Avionics/mitred", "workflow_ref": "Metis-Avionics/mitred/.github/workflows/ci.yml@refs/heads/main",
         "run_id": "1001", "iat": NOW - 60, "exp": NOW + 300}
    c.update(kw); return c

def manifest(**kw):
    m = {"repo": "Metis-Avionics/mitred", "ref": "refs/heads/main", "trigger": "push",
         "commit_sha": "b" * 40, "fork": False, "runner_labels": ["ubuntu-24.04"],
         "runner_ephemeral": True, "runner_image_digest": "sha256:" + "c" * 64,
         "permissions": {"contents": "read", "id-token": "write", "attestations": "write"},
         "attest_job": True, "publish": True, "artifact": "mitred.tar.gz",
         "artifact_sha256": "d" * 64,
         "actions": [f"actions/checkout@{SHA40}", f"actions/attest-build-provenance@{SHA40}"],
         "tools": {"rustc": "sha256:" + "e" * 64}}
    m.update(kw); return m

def expect_refusal(fn, needle):
    try: fn()
    except Refusal as e:
        assert any(n in str(e) for n in needle.split("|")), f"{needle!r} not in {e}"; return
    raise AssertionError(f"expected Refusal containing {needle!r}")

def t_happy():
    ct = CiTrust(KEY, now=NOW); out = ct.run_ci_cycle(claims(), manifest())
    assert out["status"] == "TRUSTED" and len(out["receipts"]) == 5
    assert ct.verify_chain(out["receipts"]) is True

def t_wrong_audience(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(aud="other"), manifest()), "audience")
def t_expired(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(exp=NOW - 10), manifest()), "expired")
def t_sub_spoof(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(sub="repo:Evil/repo:ref:refs/heads/main"), manifest()), "subject")
def t_replay():
    ct = CiTrust(KEY, now=NOW); ct.run_ci_cycle(claims(), manifest())
    expect_refusal(lambda: ct.run_ci_cycle(claims(), manifest()), "replay")
def t_ref_mismatch(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(), manifest(ref="refs/heads/dev")), "ref mismatch")
def t_pull_request_target(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(), manifest(trigger="pull_request_target")), "pull_request_target")
def t_fork_write(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(), manifest(fork=True, permissions={"contents": "write"})), "fork")
def t_write_all(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(), manifest(permissions={"*": "write-all"})), "write-all")
def t_tag_pin(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(), manifest(actions=["actions/checkout@v4"])), "SHA-pinned")
def t_untrusted_runner(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(), manifest(runner_labels=["self-hosted-random"])), "runner")
def t_publish_no_attest(): expect_refusal(lambda: CiTrust(KEY, now=NOW).run_ci_cycle(claims(), manifest(attest_job=False, permissions={"contents": "read"})), "id-token|attestation|publish")
def t_direct_stage(): expect_refusal(lambda: CiTrust(KEY, now=NOW).direct_stage_call("authorize"), "not individually callable")
def t_tampered_chain():
    ct = CiTrust(KEY, now=NOW); out = ct.run_ci_cycle(claims(), manifest())
    bad = copy.deepcopy(out["receipts"]); bad[2]["data"]["actions"] = 999
    expect_refusal(lambda: ct.verify_chain(bad), "signature")

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("t_")]
    for fn in tests: fn(); print("PASS", fn.__name__)
    print(f"{len(tests)}/{len(tests)} passed")
