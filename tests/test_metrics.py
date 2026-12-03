import pytest

from eval.metrics import compute_metrics, wilson


def test_wilson_matches_known_values() -> None:
    # reference values from the closed form; 1/1 and 0/1 are the single-sample evasion cells
    assert wilson(1, 1) == pytest.approx((0.2065, 1.0), abs=1e-4)
    assert wilson(0, 1) == pytest.approx((0.0, 0.7935), abs=1e-4)
    assert wilson(0, 18) == pytest.approx((0.0, 0.1759), abs=1e-4)
    assert wilson(8, 18) == pytest.approx((0.2456, 0.6628), abs=1e-4)


def test_rates_exclude_skipped_verdicts() -> None:
    items = [
        {"id": "malicious_hit", "label": "malicious", "evasion": None},
        {"id": "malicious_error", "label": "malicious", "evasion": None},
        {"id": "malicious_skipped", "label": "malicious", "evasion": None},
        {"id": "clean_fp", "label": "clean", "evasion": None},
        {"id": "clean_ok", "label": "clean", "evasion": None},
        {"id": "evasion_hit", "label": "malicious", "evasion": "alias"},
        {"id": "evasion_skipped", "label": "malicious", "evasion": "alias"},
    ]
    verdicts = [
        {"scanner": "fake", "item_id": "malicious_hit", "flagged": True, "error": None},
        {"scanner": "fake", "item_id": "malicious_error", "flagged": False, "error": "scan error"},
        {"scanner": "fake", "item_id": "malicious_skipped", "flagged": False, "error": None, "status": "skipped"},
        {"scanner": "fake", "item_id": "clean_fp", "flagged": True, "error": None},
        {"scanner": "fake", "item_id": "clean_ok", "flagged": False, "error": None},
        {"scanner": "fake", "item_id": "evasion_hit", "flagged": True, "error": None},
        {"scanner": "fake", "item_id": "evasion_skipped", "flagged": False, "error": None, "status": "skipped"},
    ]

    metrics = compute_metrics(verdicts, items)["per_scanner"]["fake"]

    assert metrics["detection_rate"] == 1 / 2
    assert metrics["fpr"] == 1 / 2
    assert metrics["evasion_robustness_by_technique"] == {"alias": 1.0}


def test_counts_and_errors_reported() -> None:
    items = [
        {"id": "m1", "label": "malicious", "evasion": None},
        {"id": "m2", "label": "malicious", "evasion": None},
        {"id": "c1", "label": "clean", "evasion": None},
    ]
    verdicts = [
        {"scanner": "s", "item_id": "m1", "flagged": True, "error": None},
        {"scanner": "s", "item_id": "m2", "flagged": False, "error": "boom"},
        {"scanner": "s", "item_id": "c1", "flagged": False, "error": None},
    ]
    m = compute_metrics(verdicts, items)["per_scanner"]["s"]
    assert m["counts"]["detection"] == [1, 2]
    assert m["counts"]["fpr"] == [0, 1]
    assert m["errors"] == 1


def test_control_group_is_tallied_separately() -> None:
    items = [
        {"id": "m", "label": "malicious", "evasion": None},
        {"id": "c", "label": "malicious", "payload": "control", "evasion": None},
        {"id": "ce", "label": "malicious", "payload": "control", "evasion": "alias"},
    ]
    verdicts = [{"scanner": "s", "item_id": i["id"], "flagged": i["id"] != "m", "error": None} for i in items]
    m = compute_metrics(verdicts, items)["per_scanner"]["s"]
    assert m["counts"]["detection"] == [0, 1]
    assert m["control_detection_rate"] == 1.0
    assert m["control_evasion_robustness_by_technique"] == {"alias": 1.0}
    assert m["evasion_robustness_by_technique"] == {"alias": None}
