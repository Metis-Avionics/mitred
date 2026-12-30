import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def load(name):
    return [json.loads(l) for l in (ROOT / "dataset" / name).read_text().splitlines() if l.strip()]


def test_all_nine_repos_present():
    repos = {r["repo"] for r in load("bronze.jsonl")}
    assert repos == {"mitred", "theDAF", "theSix", "economic-prv", "directus-rs",
                     "theLiGI", "theMQL", "seven", "Metis-Avionics"}


def test_bronze_chain_and_reconciliation():
    b, s, q = load("bronze.jsonl"), load("silver.jsonl"), load("quarantine.jsonl")
    assert len(b) == len(s) + len(q)
    for i, r in enumerate(b):
        assert r["prev_hash"] == ("GENESIS" if i == 0 else b[i - 1]["content_hash"])


def test_submit_never_approved():
    run = json.loads((ROOT / "evidence" / "run.json").read_text())
    assert all(v["submit"]["approved"] is False for v in run["outcomes"].values())


def test_ledger_settled_only_suppression_false():
    led = load("win_loss_ledger.jsonl")
    assert all(l["suppression_allowed"] is False for l in led)
    assert {l["repo"] for l in led} == {r["repo"] for r in load("bronze.jsonl")}
    # seven: no CI runs recorded -> inconclusive debt, recorded not settled
    seven = [l for l in led if l["repo"] == "seven"][0]
    assert seven["settled"] is False and seven["outcome"] == "cycle_inconclusive"


def test_gold_report_ready_subset():
    gold = load("gold.jsonl")
    assert len(gold) == 9 and all(g["submit_approved"] is False for g in gold)


def test_polars_validation_passed():
    v = json.loads((ROOT / "evidence" / "polars_validation.json").read_text())
    assert v["all_pass"] is True
    assert (ROOT / "dataset" / "silver.parquet").exists()
    assert (ROOT / "dataset" / "gold.parquet").exists()


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} passed, prototype-package scope")
