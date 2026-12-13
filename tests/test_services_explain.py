import pytest

from patchwise import services
from patchwise.explain.validator import validate_explanation
from patchwise.ingest.epss import load_epss
from patchwise.ingest.inventory import import_inventory
from patchwise.ingest.kev import load_kev
from patchwise.ingest.nvd import load_nvd
from patchwise.ingest.sbom import import_sbom


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "ex.db"
    import_inventory("data/synthetic/assets.csv", path)
    for asset in ("A001", "A002", "A003"):
        import_sbom(f"data/synthetic/sbom_{asset}.json", asset, path)
    load_kev("data/snapshots/kev_sample.json", path)
    load_nvd("data/snapshots/nvd_sample.json", path)
    load_epss("data/snapshots/epss_sample.csv", path)
    services.run_matching(path)
    return path


def test_every_ranked_item_gets_a_valid_template_explanation(db):
    ranked = services.list_ranked_explained(db)
    assert ranked, "sample data should produce findings"
    for item in ranked:
        assert item["explanation"]["source"] == "template"
        assert validate_explanation(item["explanation"]["text"], item) == []


def test_explaining_does_not_change_the_ranking(db):
    plain = [(i["match_id"], i["rank"], round(i["score"], 6)) for i in services.list_ranked(db)]
    explained = [(i["match_id"], i["rank"], round(i["score"], 6)) for i in services.list_ranked_explained(db)]
    assert plain == explained


def test_a_lying_llm_is_replaced_by_the_template(db):
    ranked = services.list_ranked_explained(db, llm=lambda prompt: "Score is 12.3 for CVE-1999-0001.")
    assert all(i["explanation"]["source"] == "template" for i in ranked)
    assert all("validation failed" in i["explanation"]["fallback_reason"] for i in ranked)


def test_no_findings_gives_an_empty_list(tmp_path):
    assert services.list_ranked_explained(tmp_path / "empty.db") == []