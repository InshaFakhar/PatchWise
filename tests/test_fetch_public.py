import csv
import json
from pathlib import Path

import pytest

from patchwise.ingest import fetch_public as fp
from patchwise.ingest.epss import validate_epss
from patchwise.ingest.kev import validate_kev
from patchwise.ingest.nvd import validate_nvd

SNAP = Path("data/snapshots")
NVD_SAMPLE = json.loads((SNAP / "nvd_sample.json").read_text(encoding="utf-8"))
NVD_BY_ID = {v["cve"]["id"]: v for v in NVD_SAMPLE["vulnerabilities"]}
EPSS_ROWS = list(csv.DictReader(
    [ln for ln in (SNAP / "epss_sample.csv").read_text(encoding="utf-8").splitlines() if not ln.startswith("#")]))


def fake_get_factory(calls=None, fail_nvd_first=0):
    state = {"nvd_failures": 0}

    def fake_get(url, headers=None):
        if calls is not None:
            calls.append((url, headers))
        if url == fp.KEV_URL:
            return (SNAP / "kev_sample.json").read_bytes()
        if url.startswith("https://services.nvd.nist.gov"):
            if state["nvd_failures"] < fail_nvd_first:
                state["nvd_failures"] += 1
                raise fp.FetchError("HTTPStatusError: 503")
            cve = url.split("cveId=")[1]
            found = [NVD_BY_ID[cve]] if cve in NVD_BY_ID else []
            return json.dumps({"totalResults": len(found), "vulnerabilities": found}).encode()
        if url.startswith("https://api.first.org"):
            wanted = url.split("cve=")[1].split(",")
            data = [{"cve": r["cve"], "epss": r["epss"], "percentile": r["percentile"], "date": "2026-10-15"}
                    for r in EPSS_ROWS if r["cve"] in wanted]
            return json.dumps({"status": "OK", "data": data}).encode()
        raise AssertionError(f"unexpected url {url}")
    return fake_get


def cve_file(tmp_path, text):
    path = tmp_path / "cves.txt"
    path.write_text(text, encoding="utf-8")
    return path


# ---------- the CVE list ----------

def test_cve_list_ignores_comments_blank_lines_and_duplicates(tmp_path):
    path = cve_file(tmp_path, "# header\nCVE-2021-44228  # log4shell\n\nCVE-2014-0160\nCVE-2021-44228\n")
    assert fp.read_cve_list(path) == ["CVE-2021-44228", "CVE-2014-0160"]


def test_cve_list_rejects_a_line_that_is_not_a_cve_id(tmp_path):
    with pytest.raises(fp.FetchError, match="line 2"):
        fp.read_cve_list(cve_file(tmp_path, "CVE-2021-44228\nhttp://evil.example\n"))


def test_the_real_cve_list_in_the_project_is_valid():
    ids = fp.read_cve_list("data/real/cve_list.txt")
    assert len(ids) == 15 and "CVE-2021-44228" in ids and len(set(ids)) == 15


# ---------- each source ----------

def test_kev_is_saved_exactly_as_downloaded(tmp_path):
    info = fp.fetch_kev(fake_get_factory(), tmp_path)
    assert (tmp_path / "kev.json").read_bytes() == (SNAP / "kev_sample.json").read_bytes()
    assert info["records"] == 3 and validate_kev(tmp_path / "kev.json").errors == []


def test_kev_rejects_an_answer_that_is_not_the_catalog(tmp_path):
    with pytest.raises(fp.FetchError):
        fp.fetch_kev(lambda url, headers=None: b"<html>blocked</html>", tmp_path)
    with pytest.raises(fp.FetchError):
        fp.fetch_kev(lambda url, headers=None: b'{"vulnerabilities": []}', tmp_path)
    assert not (tmp_path / "kev.json").exists()


def test_nvd_waits_between_requests_and_the_file_passes_our_validator(tmp_path):
    waits = []
    ids = ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]
    info = fp.fetch_nvd(fake_get_factory(), ids, tmp_path, sleep=waits.append)
    assert info["records"] == 3 and info["missing"] == []
    assert waits == [fp.NVD_DELAY_SECONDS] * 2              # between requests, not before the first
    report = validate_nvd(tmp_path / "nvd.json")
    assert report.errors == [] and {r["cve_id"] for r in report.valid} == set(ids)


def test_nvd_reports_a_cve_it_could_not_find_and_keeps_the_rest(tmp_path):
    info = fp.fetch_nvd(fake_get_factory(), ["CVE-2099-0001", "CVE-2099-9999"], tmp_path, sleep=lambda s: None)
    assert info["records"] == 1 and info["missing"] == ["CVE-2099-9999"]


def test_nvd_retries_after_a_temporary_failure(tmp_path):
    waits = []
    info = fp.fetch_nvd(fake_get_factory(fail_nvd_first=2), ["CVE-2099-0001"], tmp_path, sleep=waits.append)
    assert info["records"] == 1 and len(waits) == 2          # waited twice, then it worked


def test_nvd_gives_up_with_a_clear_error_when_nothing_works(tmp_path):
    with pytest.raises(fp.FetchError, match="no CVE could be downloaded"):
        fp.fetch_nvd(fake_get_factory(fail_nvd_first=99), ["CVE-2099-0001"], tmp_path, sleep=lambda s: None)
    assert not (tmp_path / "nvd.json").exists()


def test_nvd_api_key_is_sent_as_a_header_and_speeds_up_requests(tmp_path):
    calls, waits = [], []
    fp.fetch_nvd(fake_get_factory(calls), ["CVE-2099-0001", "CVE-2099-0002"], tmp_path,
                 sleep=waits.append, api_key="TEST-KEY")
    assert all(headers == {"apiKey": "TEST-KEY"} for _, headers in calls)
    assert waits == [fp.NVD_DELAY_WITH_KEY]


def test_epss_csv_is_converted_to_our_layout_and_loads(tmp_path):
    ids = ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-7777"]
    info = fp.fetch_epss(fake_get_factory(), ids, tmp_path)
    assert info["missing"] == ["CVE-2099-7777"] and info["score_date"] == "2026-10-15"
    report = validate_epss(tmp_path / "epss.csv")
    assert report.errors == [] and report.score_date == "2026-10-15"
    assert {r["cve_id"]: r["epss_score"] for r in report.valid}["CVE-2099-0001"] == 0.91


def test_epss_asks_in_batches_so_the_url_stays_short(tmp_path):
    calls = []
    ids = [f"CVE-2099-{n:04d}" for n in range(5000, 5000 + fp.EPSS_BATCH + 5)]
    with pytest.raises(fp.FetchError):                       # none of these exist: that is fine here
        fp.fetch_epss(fake_get_factory(calls), ids, tmp_path)
    assert len(calls) == 2


# ---------- the command ----------

def test_main_downloads_all_three_and_records_where_the_data_came_from(tmp_path, capsys):
    cves = cve_file(tmp_path, "CVE-2099-0001\nCVE-2099-0002\n")
    out = tmp_path / "out"
    code = fp.main(["--cves", str(cves), "--out", str(out)], get=fake_get_factory(), sleep=lambda s: None)
    assert code == 0
    assert {p.name for p in out.iterdir()} == {"kev.json", "nvd.json", "epss.csv", "FETCH_INFO.json"}
    info = json.loads((out / "FETCH_INFO.json").read_text(encoding="utf-8"))
    assert info["nvd"]["records"] == 2 and info["cve_list"] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert "fetched_at" in info and "ok: 2 records" in capsys.readouterr().out


def test_main_returns_an_error_code_when_a_source_fails_but_still_saves_the_others(tmp_path, capsys):
    def flaky(url, headers=None):
        if url == fp.KEV_URL:
            raise fp.FetchError("ConnectError: no internet")
        return fake_get_factory()(url, headers)
    cves = cve_file(tmp_path, "CVE-2099-0001\n")
    out = tmp_path / "out"
    assert fp.main(["--cves", str(cves), "--out", str(out)], get=flaky, sleep=lambda s: None) == 1
    assert (out / "nvd.json").exists() and not (out / "kev.json").exists()
    assert "FAILED: ConnectError" in capsys.readouterr().out


def test_main_can_download_one_source_only(tmp_path):
    cves = cve_file(tmp_path, "CVE-2099-0001\n")
    out = tmp_path / "out"
    assert fp.main(["--cves", str(cves), "--out", str(out), "--only", "epss"],
                   get=fake_get_factory(), sleep=lambda s: None) == 0
    assert (out / "epss.csv").exists() and not (out / "nvd.json").exists()


def test_main_stops_cleanly_when_the_cve_list_is_missing(tmp_path, capsys):
    assert fp.main(["--cves", str(tmp_path / "nope.txt"), "--out", str(tmp_path)]) == 1
    assert "Error" in capsys.readouterr().out