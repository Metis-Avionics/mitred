import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from swiss_cheese import Case, Event, Hole, Layer, MappingError, fixture_case  # noqa: E402


def test_chain_valid_and_tamper_detected():
    case = fixture_case()
    assert case.verify_chain()
    case.events = case.events[:-1] + (replace(case.events[-1], title="rewritten"),)
    assert not case.verify_chain()


def test_unmapped_event_refused_fail_closed():
    layers = (Layer("a", "A", "active"),)
    holes = (Hole("H", "a", "hole", 0, None, "D3-ACH"),)
    for bad in (
        Event("x", 0, "bug", "no framework", evidence="e"),
        Event("x", 0, "bug", "no defence", attack="T1190", evidence="e"),
        Event("x", 0, "bug", "no evidence", attack="T1190", d3fend="D3-ACH"),
    ):
        try:
            Case(layers, holes, (bad,))
            raise AssertionError("unmapped event accepted")
        except MappingError:
            pass


def test_alignment_all_layers_at_exploit():
    a = fixture_case().alignment(0)
    assert a["trajectory_through"] is True
    assert a["alignment_index"] == 1.0
    assert a["latent_layers_breached"] == ["engineering", "governance"]


def test_closing_one_layer_breaks_alignment():
    # Token hole closes at t=7200: trajectory no longer passes through.
    a = fixture_case().alignment(7200)
    assert a["trajectory_through"] is False
    assert "identity" not in a["layers_breached"]


def test_counterfactual_close_identity_prevents_downstream():
    cf = fixture_case().close_hole("H-ID", -3600)
    assert cf["prevented"] == ["e2", "e3", "e4", "e5", "e6", "e7"]
    assert cf["survived"] == ["e1"]
    assert cf["label"] == "counterfactual_not_a_fact"


def test_late_closure_saves_strictly_less():
    case = fixture_case()
    early = len(case.close_hole("H-DET", -3600)["prevented"])
    late = len(case.close_hole("H-DET", 3600)["prevented"])
    assert early > late


def test_trace_impact_back_to_bug():
    ids = [e.id for e in fixture_case().trace("e7")]
    assert ids == ["e1", "e2", "e3", "e4", "e5", "e6", "e7"]


def test_replay_deterministic_and_time_scoped():
    case = fixture_case()
    r1, r2 = case.replay(1800), case.replay(1800)
    assert r1["state_hash"] == r2["state_hash"]
    assert r1["events"] == ["e1", "e2", "e3", "e4", "e5"]
    assert case.replay(-7200)["events"] == ["e1"]


def test_framework_coverage_complete():
    cov = fixture_case().framework_coverage()
    assert cov["events"] == 7
    assert cov["attack_mapped"] == 6
    assert cov["atlas_mapped"] == 1
    assert cov["d3fend_mapped"] == 7
    assert "ai_abuse" in cov["stages"]


def test_hole_leverage_ranks_latent_holes_first():
    # Reason's point, measured: the latent governance/engineering holes
    # prevent the whole chain; the active identity hole prevents 6 of 7.
    rows = fixture_case().hole_leverage()
    assert rows[0]["prevented"] == 7
    assert rows[0]["hole"] in ("H-ENG", "H-GOV")
    by_hole = {r["hole"]: r["prevented"] for r in rows}
    assert by_hole["H-ID"] == 6


def test_board_view_has_no_technique_names():
    view = fixture_case().board_view(0)
    text = str(view)
    for token in ("T1190", "AML.", "D3-", "CWE-"):
        assert token not in text
    assert view["trajectory_through_all_layers"] is True


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in tests:
        fn()
        print(f"PASS {fn.__name__}")
    print(f"{len(tests)}/{len(tests)} passed")
