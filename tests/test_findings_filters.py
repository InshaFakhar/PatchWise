"""Redesign: priority bands, severity, review status, asset/CVE filters, paging, exports and
the Reports numbers. Service level only, so it also runs without FastAPI."""
import pytest

from patchwise import services
from patchwise.auth import users
from tests.test_web_helpers import load_everything


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "f.db"
    load_everything(path)
    services.run_matching(path)
    return path


def test_priority_band_edges():
    assert [services.priority_of(s) for s in (100, 90, 89.9, 70, 69.9, 50, 49.9, 0)] == [
        "critical", "critical", "high", "high", "medium", "medium", "low", "low"]


def test_severity_follows_cvss_rating():
    assert [services.severity_of(x) for x in (10, 9.0, 8.9, 7.0, 6.9, 4.0, 3.9, 0.1, None)] == [
        "critical", "critical", "high", "high", "medium", "medium", "low", "low", "unknown"]


def test_every_row_has_priority_severity_and_review(db):
    for f in services.findings_view(db)["rows"]:
        assert f["priority"] in services.PRIORITY_ORDER
        assert f["severity"] in services.SEVERITY_ORDER
        assert f["review"] == "undecided"


def test_priority_filter_matches_the_score_bands(db):
    for p in services.PRIORITY_ORDER:
        rows = services.findings_view(db, priority=p)["rows"]
        assert all(services.priority_of(f["score"]) == p for f in rows)
    counts = services.findings_view(db)["priority_counts"]
    assert sum(counts.values()) == services.findings_view(db)["total"]


def test_filters_can_be_combined(db):
    v = services.findings_view(db, priority="critical", kev="yes", status="confirmed")
    assert all(f["priority"] == "critical" and f["in_kev"] and f["status"] == "confirmed" for f in v["rows"])


def test_asset_and_cve_filters(db):
    asset = services.findings_view(db)["rows"][0]["asset_id"]
    assert {f["asset_id"] for f in services.findings_view(db, asset=asset)["rows"]} == {asset}
    assert all("2099-0001" in f["cve_id"] for f in services.findings_view(db, cve="2099-0001")["rows"])
    assert services.findings_view(db, asset="NOPE")["shown"] == services.findings_view(db)["total"]  # unknown value ignored


def test_review_filter_follows_the_latest_decision(db):
    f = services.findings_view(db)["rows"][0]
    services.record_decision(f["component_id"], f["cve_id"], "bump", "in KEV", "tester", db)
    assert services.findings_view(db, review="bump")["shown"] == 1
    assert services.findings_view(db, review="undecided")["shown"] == services.findings_view(db)["total"] - 1
    services.record_decision(f["component_id"], f["cve_id"], "defer", "later", "tester", db)
    assert services.findings_view(db, review="bump")["shown"] == 0
    assert services.findings_view(db, review="defer")["shown"] == 1


def test_all_sort_choices_work_and_keep_ranks(db):
    base = {f["match_id"]: (f["rank"], f["score"]) for f in services.findings_view(db)["rows"]}
    for key, _ in services.findings_view(db)["sort_choices"]:
        rows = services.findings_view(db, sort=key)["rows"]
        assert {f["match_id"]: (f["rank"], f["score"]) for f in rows} == base


def test_kev_sort_puts_listed_findings_first(db):
    flags = [f["in_kev"] for f in services.findings_view(db, sort="kev")["rows"]]
    assert flags == sorted(flags, reverse=True)


def test_hostile_filter_values_are_ignored(db):
    v = services.findings_view(db, priority="x'; --", severity="<b>", review="zz", asset="../..", page="abc")
    assert v["shown"] == v["total"] and v["page"] == 1 and v["active"] == {}


def test_paging(db, monkeypatch):
    monkeypatch.setattr(services, "PER_PAGE", 4)
    v1 = services.findings_view(db, page=1)
    v3 = services.findings_view(db, page=3)
    assert v1["pages"] == 3 and len(v1["page_rows"]) == 4 and len(v3["page_rows"]) == 2
    assert services.findings_view(db, page=99)["page"] == 3      # out of range -> last page
    assert services.findings_view(db, page=-5)["page"] == 1


def test_findings_csv_uses_the_same_filters(db):
    text = services.findings_csv(db, priority="critical")
    lines = text.strip().splitlines()
    assert lines[0].startswith("patchwise_rank,score,priority,cve_id")
    assert len(lines) - 1 == services.findings_view(db, priority="critical")["shown"]
    assert all(",critical," in line for line in lines[1:])


def test_findings_csv_protects_against_spreadsheet_formulas(db):
    import sqlite3
    conn = sqlite3.connect(db)
    conn.execute("UPDATE assets SET hostname = '=HYPERLINK(\"x\")' WHERE asset_id = 'A001'")
    conn.commit(); conn.close()
    assert "'=HYPERLINK" in services.findings_csv(db)


def test_finding_detail_has_real_public_data_and_software_facts(db):
    f = next(f for f in services.findings_view(db)["rows"] if f["cve_id"] == "CVE-2099-0001" and f["status"] == "confirmed")
    d = services.get_finding(f["match_id"], db)
    assert d["cve"]["description"] and d["kev"]["due_date"] and d["epss"]["epss_score"] == pytest.approx(0.91)
    assert d["component"]["name"] == "examplelib" and d["affected_range"] == "< 2.4.0"
    assert d["f"]["priority"] == "critical" and d["f"]["severity"] == "high"


def test_reports_summary_adds_up(db):
    r = services.reports_summary(db)
    assert sum(r["priority_counts"].values()) == r["total"] == sum(r["status_counts"].values())
    assert sum(r["review_counts"].values()) == r["total"]
    assert r["kev"] == len([f for f in services.findings_view(db)["rows"] if f["in_kev"]])
    assert len(r["shortlist"]) == min(10, r["total"])
    assert [f["rank"] for f in r["shortlist"]] == sorted(f["rank"] for f in r["shortlist"])


def test_data_sources_report_the_fetch_log(db):
    by = {s["source"]: s for s in services.data_sources(db)}
    assert by["NVD"]["records"] > 0 and by["KEV"]["records"] > 0 and by["EPSS"]["records"] > 0
    assert by["NVD"]["log"]["status"] == "ok"


def test_dashboard_has_the_new_blocks(db):
    d = services.dashboard_summary(db)
    assert sum(d["priority_counts"].values()) == d["findings"]
    assert len(d["attention"]) <= 6 and all(f["review"] == "undecided" for f in d["attention"])


def test_asset_findings_only_for_that_asset(db):
    rows = services.asset_findings("A001", db)
    assert rows and all(f["asset_id"] == "A001" for f in rows)
    assert services.asset_findings("NOPE", db) == []