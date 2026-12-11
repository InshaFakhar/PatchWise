"""The Findings page data (filters, search, sort) and the Finding detail data."""
import pytest

from patchwise import services
from tests.test_web_helpers import load_everything


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "f.db"
    load_everything(path)
    services.run_matching(path)
    return path


def test_unfiltered_view_lists_everything_in_rank_order(db):
    v = services.findings_view(db)
    assert v["total"] == v["shown"] == 10 and not v["filtered"]
    assert [f["rank"] for f in v["rows"]] == list(range(1, 11))


def test_status_filter_and_needs_check_group(db):
    assert {f["status"] for f in services.findings_view(db, status="confirmed")["rows"]} == {"confirmed"}
    check = services.findings_view(db, status="check")
    assert check["shown"] == 7 and all(f["status"] != "confirmed" for f in check["rows"])


def test_kev_filter_shows_only_listed_findings(db):
    rows = services.findings_view(db, kev="yes")["rows"]
    assert rows and all(f["in_kev"] for f in rows)


def test_search_matches_cve_host_or_software_ignoring_case(db):
    assert services.findings_view(db, q="CVE-2099-0001")["shown"] >= 1
    assert services.findings_view(db, q="WEB-PROD")["shown"] >= 1
    assert services.findings_view(db, q="no-such-thing")["shown"] == 0


def test_bad_filter_values_are_ignored_not_trusted(db):
    v = services.findings_view(db, status="'; DROP TABLE matches;--", kev="maybe", sort="nope")
    assert v["shown"] == v["total"] == 10 and v["status"] == "" and v["sort"] == "rank"


def test_filters_never_change_a_score_or_rank(db):
    base = {f["match_id"]: (f["rank"], f["score"]) for f in services.findings_view(db)["rows"]}
    for f in services.findings_view(db, status="check", sort="asset")["rows"]:
        assert base[f["match_id"]] == (f["rank"], f["score"])


def test_sort_by_cvss_puts_highest_first_and_unknown_last(db):
    scores = [f["cvss_score"] for f in services.findings_view(db, sort="cvss")["rows"]]
    known = [s for s in scores if s is not None]
    assert known == sorted(known, reverse=True)
    assert scores[len(known):] == [None] * (len(scores) - len(known))


def test_finding_detail_breakdown_adds_up_to_the_score(db):
    mid = services.findings_view(db)["rows"][0]["match_id"]
    d = services.get_finding(mid, db)
    assert sum(p["points"] for p in d["parts"]) == pytest.approx(d["f"]["score"])
    assert sum(p["width"] for p in d["parts"]) == pytest.approx(d["f"]["score"], abs=0.1)
    assert [p["name"] for p in d["parts"]] == ["cvss", "epss", "kev", "criticality", "exposure"]
    assert d["decision"] is None and d["history"] == []


def test_finding_detail_for_unknown_id_is_none(db):
    assert services.get_finding(987654, db) is None


def test_finding_detail_shows_a_decision_after_it_is_saved(db):
    f = services.findings_view(db)["rows"][0]
    services.record_decision(f["component_id"], f["cve_id"], "bump", "business critical", "insha", db)
    d = services.get_finding(f["match_id"], db)
    assert d["decision"]["action"] == "bump" and len(d["history"]) == 1
    assert d["f"]["score"] == f["score"]          # the decision did not change the score