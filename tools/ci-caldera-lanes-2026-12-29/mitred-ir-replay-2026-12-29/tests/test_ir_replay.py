import math
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ir_replay import (  # noqa: E402
    CustodyChain, Event, FrameEKF, blast_radius, board_view,
    centroid_drift, fixture_chain, nearest_prior, q_angle_between,
    q_axis_angle, q_canonical, q_rotate, replay,
)


def test_chain_verify_and_dedupe_and_tamper():
    c = fixture_chain()
    assert c.verify()
    assert not c.append(c.events[0])  # duplicate (source,event_id)
    c.events[2] = Event("e3", -2400, "edr", "tampered", ("host:x",), (0, 0, 0))
    assert not c.verify()


def test_replay_is_deterministic_and_rewindable():
    c = fixture_chain()
    a, b = replay(c, 1800), replay(c, 1800)
    assert a.state_hash() == b.state_hash()
    early = replay(c, -3300)
    assert early.applied == ["e1", "e2"]
    assert "process:orders" not in early.active_nodes
    assert replay(c, -3601).applied == []


def test_hypergraph_blast_radius():
    c = fixture_chain()
    reached = blast_radius(replay(c, 1800), "user:aoife")
    assert {"host:ws-114", "svc:erp-api", "db:orders",
            "process:orders", "egress"} <= reached
    # before host execution, orders process not yet coupled
    assert "process:orders" not in blast_radius(replay(c, -3300), "user:aoife")


def test_exposure_integration():
    c = fixture_chain()
    st = replay(c, 1800)
    # orders exposed from t=-1200 at 40k/h through t=1800 => 3000s
    assert abs(st.exposure_eur - 40_000 * 3000 / 3600) < 1e-6
    assert st.eur_per_hour == 40_000


def test_counterfactual_containment_prevents_downstream():
    c = fixture_chain()
    cf = replay(c, 1800, contain=("host:ws-114", -2400))
    assert cf.counterfactual
    # e3 touches host; e4/e6 descend from it; e5/e7 too
    assert set(cf.prevented) == {"e3", "e4", "e5", "e6", "e7"}
    assert cf.exposure_eur == 0.0
    # factual chain untouched by branching
    assert replay(c, 1800).prevented == []


def test_counterfactual_late_containment_saves_less():
    c = fixture_chain()
    early = replay(c, 1800, contain=("host:ws-114", -2400))
    late = replay(c, 1800, contain=("host:ws-114", 900))
    assert early.exposure_eur < late.exposure_eur < replay(c, 1800).exposure_eur + 1


def test_vector_view_nearest_and_drift():
    c = fixture_chain()
    near = nearest_prior(c, c.events[5])  # e6 exfil staging
    assert near and near[0][1] >= near[-1][1]
    assert centroid_drift(c, -3600, 1800) > 0.1


def test_quaternion_double_cover_and_rotation():
    q = q_axis_angle((0, 1, 0), math.pi / 2)
    assert q_canonical(q) == q_canonical(tuple(-x for x in q))
    v = q_rotate(q, (1.0, 0.0, 0.0))
    assert abs(v[0]) < 1e-9 and abs(abs(v[2]) - 1.0) < 1e-9


def test_frame_ekf_tracks_through_pitch_90():
    # true frame rotates about y through pitch 90deg (Euler singular)
    ekf = FrameEKF()
    truth = q_axis_angle((0, 1, 0), 0.0)
    for i in range(1, 41):
        truth = q_axis_angle((0, 1, 0), i * (math.pi / 2) / 40)
        ekf.predict((0.0, (math.pi / 2) / 40, 0.0), 1.0)
        if i % 5 == 0:
            ekf.update(truth)
    assert q_angle_between(ekf.q, truth) < 0.05
    assert ekf.var < 0.04  # uncertainty shrank with anchors


def test_frame_canonicalisation_aligns_sources():
    # source frame rotated 90deg about y vs canonical; same physical
    # triad observation must canonicalise to the same vector
    q_src = q_axis_angle((0, 1, 0), math.pi / 2)
    ekf = FrameEKF(q0=q_src)
    physical = (1.0, 0.0, 0.0)
    observed_in_source = q_rotate(q_src, physical)
    back = ekf.canonicalise(observed_in_source)
    assert all(abs(a - b) < 1e-9 for a, b in zip(back, physical))


def test_board_view_no_technique_names_and_labels():
    c = fixture_chain()
    text = board_view(c, 1800, contain=("host:ws-114", -2400))
    for kind in ("phishing", "credential-use", "exfil", "host-execution"):
        assert kind not in text
    assert "UNCALIBRATED_SYNTHETIC" in text
    assert "COUNTERFACTUAL" in text and "not a fact" in text


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"{len(fns)}/{len(fns)} prototype-package scope")
