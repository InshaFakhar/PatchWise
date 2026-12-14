"""Redesigned pages: every page renders, filters/exports/forms work, viewers stay read-only."""
import pytest
from fastapi.testclient import TestClient

from patchwise import services
from patchwise.auth import users
from patchwise.web.app import create_app
from tests.test_web_helpers import load_everything


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "w.db"
    load_everything(path)
    return path


@pytest.fixture
def client(db):
    c = TestClient(create_app(db))
    c.post("/matching/run", follow_redirects=True)
    return c


def test_every_page_renders_with_data(client):
    for path in ("/", "/dashboard", "/findings", "/ranking", "/queue", "/audit", "/reports", "/upload", "/assets/A001"):
        assert client.get(path).status_code == 200, path


def test_every_page_renders_without_data(db):
    empty = TestClient(create_app(db))
    for path in ("/", "/dashboard", "/findings", "/ranking", "/queue", "/audit", "/reports", "/upload"):
        assert empty.get(path).status_code == 200, path


def test_sidebar_has_reports_link(client):
    assert 'href="/reports"' in client.get("/dashboard").text


def test_dashboard_priority_cards_link_to_filtered_findings(client):
    text = client.get("/dashboard").text
    for p in ("critical", "high", "medium", "low"):
        assert f'href="/findings?priority={p}"' in text


def test_findings_page_has_all_filters_and_table_columns(client):
    text = client.get("/findings").text
    for label in ("Priority", "CVSS severity", "Match confidence", "Review status", "Asset", "CISA KEV", "Sort by", "CVE ID", "Search"):
        assert label in text
    for column in ("<th>CVSS</th>", "<th>EPSS</th>", "<th>KEV</th>", "<th>Review</th>"):
        assert column in text


@pytest.mark.parametrize("query", ["priority=critical", "severity=high", "review=undecided", "asset=A001",
                                   "cve=2099-0001", "status=check", "kev=yes", "sort=kev", "sort=review", "page=9"])
def test_each_filter_gives_a_page(client, query):
    assert client.get("/findings?" + query).status_code == 200


def test_priority_filter_shows_only_that_band(client):
    body = client.get("/findings?priority=low").text.split("<tbody>")[1]
    assert '<i class="bi bi-circle-fill"></i>Low' in body
    for other in ("Critical", "High", "Medium"):
        assert f'<i class="bi bi-circle-fill"></i>{other}' not in body


def test_filter_chips_can_remove_a_filter(client):
    text = client.get("/findings?priority=high&kev=yes").text
    assert "priority: high" in text and 'aria-label="Remove filter kev"' in text


def test_findings_csv_download(client):
    r = client.get("/export/findings.csv?priority=critical")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert r.text.lstrip("\ufeff").splitlines()[0].startswith("patchwise_rank")


def test_reports_page_has_summary_and_export_options(client):
    text = client.get("/reports").text
    for s in ("Patch shortlist", "/export/queue.csv", "/export/queue.md", "/export/findings.csv", "Print this summary", "Method and data"):
        assert s in text


def test_finding_detail_shows_vulnerability_software_and_evidence(client, db):
    mid = services.findings_view(db)["rows"][0]["match_id"]
    text = client.get(f"/findings/{mid}").text
    for s in ("Vulnerability information", "Affected software", "Match evidence", "Why this score", "Explanation", "Analyst decision"):
        assert s in text


def test_asset_page_lists_its_findings(client):
    text = client.get("/assets/A001").text
    assert "Findings on this asset" in text and "Software components" in text


def test_import_page_shows_data_sources_and_forms(client):
    text = client.get("/upload").text
    assert 'action="/upload/inventory"' in text and 'action="/upload/sbom"' in text and "NVD" in text


def test_upload_reports_render(client):
    with open("data/synthetic/assets.csv", "rb") as f:
        r = client.post("/upload/inventory", files={"file": ("assets.csv", f, "text/csv")})
    assert r.status_code == 200 and "Inventory import report" in r.text


def test_viewer_sees_disabled_write_buttons(db):
    users.create_user(db, "vera", "a long safe passphrase 2", "viewer")
    c = TestClient(create_app(db, require_login=True))
    c.post("/login", data={"username": "vera", "password": "a long safe passphrase 2"})
    page = c.get("/findings").text
    assert "Viewers have read-only access" in page
    assert c.get("/reports").status_code == 200 and c.get("/export/findings.csv").status_code == 200


def test_new_pages_need_login(db):
    c = TestClient(create_app(db, require_login=True))
    for path in ("/reports", "/export/findings.csv"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_html_in_data_is_escaped_on_new_pages(tmp_path):
    from patchwise.ingest.inventory import import_inventory
    from patchwise.ingest.sbom import import_sbom
    from patchwise.ingest.nvd import load_nvd
    inv = tmp_path / "a.csv"
    inv.write_text("asset_id,hostname,asset_type,criticality,exposure,environment\n"
                   "A001,<script>alert(1)</script>,server,High,DMZ,prod\n", encoding="utf-8")
    db = tmp_path / "x.db"
    import_inventory(inv, db); import_sbom("data/synthetic/sbom_A001.json", "A001", db); load_nvd("data/snapshots/nvd_sample.json", db)
    c = TestClient(create_app(db)); c.post("/matching/run", follow_redirects=True)
    for path in ("/dashboard", "/findings", "/reports", "/", "/assets/A001", "/queue", "/ranking"):
        assert "<script>alert(1)</script>" not in c.get(path).text, path