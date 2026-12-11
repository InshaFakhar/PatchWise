import pytest
from fastapi.testclient import TestClient

from patchwise import services
from patchwise.ingest.epss import load_epss
from patchwise.ingest.inventory import import_inventory
from patchwise.ingest.kev import load_kev
from patchwise.ingest.nvd import load_nvd
from patchwise.ingest.sbom import import_sbom
from patchwise.web.app import create_app


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "web_ex.db"
    import_inventory("data/synthetic/assets.csv", path)
    for asset in ("A001", "A002", "A003"):
        import_sbom(f"data/synthetic/sbom_{asset}.json", asset, path)
    load_kev("data/snapshots/kev_sample.json", path)
    load_nvd("data/snapshots/nvd_sample.json", path)
    load_epss("data/snapshots/epss_sample.csv", path)
    services.run_matching(path)
    return path


def test_ranking_page_shows_an_explanation_for_each_finding(db):
    text = TestClient(create_app(db)).get("/ranking").text
    assert "<th>Why?</th>" in text and "Explain</summary>" in text
    assert "priority score of" in text and "Source: template" in text
    assert text.count("Explain</summary>") == len(services.list_ranked(db))


def test_explanation_numbers_on_the_page_match_the_scores(db):
    top = services.list_ranked(db)[0]
    text = TestClient(create_app(db)).get("/ranking").text
    assert f"Rank 1 with a priority score of {top['score']:.1f} out of 100" in text