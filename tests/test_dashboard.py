from patchwise import services
from tests.test_web_helpers import load_everything


def summary(tmp_path, run=True):
    db = tmp_path / "d.db"
    load_everything(db)
    if run:
        services.run_matching(db)
    return services.dashboard_summary(db), db


def test_dashboard_numbers_match_the_stored_data(tmp_path):
    d, db = summary(tmp_path)
    ranked = services.list_ranked(db)
    assert d["findings"] == len(ranked) > 0
    assert d["in_kev"] == sum(1 for f in ranked if f["in_kev"])
    assert d["assets"] == len(services.list_assets(db))
    assert sum(b["value"] for b in d["status_bars"]) == d["findings"]
    assert sum(b["value"] for b in d["band_bars"]) == d["findings"]
    assert sum(b["value"] for b in d["asset_bars"]) == d["findings"]
    assert sum(b["value"] for b in d["decision_bars"]) == d["findings"]


def test_top_bars_are_the_ten_best_scores_in_order(tmp_path):
    d, db = summary(tmp_path)
    scores = [b["value"] for b in d["top_bars"]]
    assert scores == sorted(scores, reverse=True) and len(scores) <= 10
    assert d["top_bars"][0]["pct"] == 100
    assert all(0 <= b["pct"] <= 100 for b in d["top_bars"])


def test_empty_database_gives_zeros_not_errors(tmp_path):
    d, _ = summary(tmp_path, run=False)
    assert d["findings"] == 0 and d["top_bars"] == []
    assert all(b["pct"] == 0 for b in d["status_bars"])


def test_a_decision_moves_a_finding_out_of_undecided(tmp_path):
    d, db = summary(tmp_path)
    first = services.list_ranked(db)[0]
    services.record_decision(first["component_id"], first["cve_id"], "accept", "ok", "tester", db)
    after = services.dashboard_summary(db)
    assert after["undecided"] == d["undecided"] - 1


# ---------- donut charts ----------

def test_donut_slices_add_up_to_the_whole_circle(tmp_path):
    d, _ = summary(tmp_path)
    for key in ("status_donut", "band_donut", "decision_donut"):
        chart = d[key]
        assert chart["total"] == d["findings"]
        assert abs(sum(s["dash"] for s in chart["slices"]) - 100) < 0.01
        assert all(abs(s["dash"] + s["gap"] - 100) < 0.01 for s in chart["slices"])


def test_donut_slices_start_where_the_previous_one_ended(tmp_path):
    d, _ = summary(tmp_path)
    slices = d["status_donut"]["slices"]
    start = 25.0                     # SVG circles start at 3 o'clock; 25 moves the start to 12 o'clock
    for s in slices:
        assert abs(s["offset"] - start) < 0.01
        start -= s["dash"]


def test_donut_of_an_empty_database_is_all_zero(tmp_path):
    d, _ = summary(tmp_path, run=False)
    chart = d["status_donut"]
    assert chart["total"] == 0 and all(s["dash"] == 0 and s["pct"] == 0 for s in chart["slices"])


def test_donut_percentages_match_the_counts():
    from patchwise.services import _donut
    chart = _donut([{"label": "a", "value": 1}, {"label": "b", "value": 3}], ["#111", "#222"])
    assert [s["pct"] for s in chart["slices"]] == [25.0, 75.0]
    assert chart["slices"][1]["offset"] == 0.0