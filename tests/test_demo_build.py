import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from patchwise import demo
from patchwise.ingest.fetch_public import read_cve_list
from patchwise.ingest.inventory import validate_inventory
from patchwise.ingest.sbom import validate_sbom


@pytest.fixture
def data_dir(tmp_path):
    """A data folder in the layout demo.build() expects, filled from the synthetic samples."""
    folder = tmp_path / "data"
    folder.mkdir()
    shutil.copy("data/synthetic/assets.csv", folder / "assets.csv")
    for asset in ("A001", "A002", "A003"):
        shutil.copy(f"data/synthetic/sbom_{asset}.json", folder / f"sbom_{asset}.json")
    shutil.copy("data/snapshots/kev_sample.json", folder / "kev.json")
    shutil.copy("data/snapshots/nvd_sample.json", folder / "nvd.json")
    shutil.copy("data/snapshots/epss_sample.csv", folder / "epss.csv")
    return folder


def test_build_loads_everything_and_ranks(data_dir, tmp_path):
    result = demo.build(data_dir, tmp_path / "demo.db")
    assert len(result["reports"]["sbom"]) == 3
    assert result["counts"]["confirmed"] >= 1 and result["ranked"]
    assert [i["rank"] for i in result["ranked"]] == list(range(1, len(result["ranked"]) + 1))


def test_build_twice_gives_the_same_ranking(data_dir, tmp_path):
    first = demo.build(data_dir, tmp_path / "a_demo.db")
    second = demo.build(data_dir, tmp_path / "b_demo.db")
    key = lambda r: [(i["cve_id"], i["asset_id"], round(i["score"], 6)) for i in r["ranked"]]
    assert key(first) == key(second)


def test_build_names_the_missing_files(data_dir, tmp_path):
    (data_dir / "nvd.json").unlink()
    with pytest.raises(FileNotFoundError, match="nvd.json"):
        demo.build(data_dir, tmp_path / "demo.db")


def test_main_fresh_deletes_only_a_demo_database(data_dir, tmp_path, capsys):
    precious = tmp_path / "patchwise.db"
    precious.write_text("do not delete me")
    assert demo.main(["--data", str(data_dir), "--db", str(precious), "--fresh"]) == 1
    assert precious.read_text() == "do not delete me"
    mine = tmp_path / "my_demo.db"
    assert demo.main(["--data", str(data_dir), "--db", str(mine), "--fresh"]) == 0
    out = capsys.readouterr().out
    assert "Findings by match status" in out and "PATCHWISE_DB" in out
    assert demo.main(["--data", str(data_dir), "--db", str(mine), "--fresh"]) == 0   # rebuild works


def test_main_without_downloaded_files_explains_what_to_do(tmp_path, capsys):
    assert demo.main(["--data", str(tmp_path), "--db", str(tmp_path / "demo.db")]) == 1
    assert "fetch_public" in capsys.readouterr().out


# ---------- the real project data (inventory and SBOMs written by the team) ----------

def test_real_inventory_is_valid():
    report = validate_inventory("data/real/assets.csv")
    assert report.errors == [] and len(report.valid_rows) == 6


def test_every_real_sbom_is_valid_and_belongs_to_a_listed_asset():
    ids = {r["asset_id"] for r in validate_inventory("data/real/assets.csv").valid_rows}
    files = sorted(Path("data/real").glob("sbom_*.json"))
    assert {f.stem.replace("sbom_", "") for f in files} == ids
    total = 0
    for f in files:
        report = validate_sbom(f)
        assert report.errors == [], f.name
        total += len(report.valid)
    assert total == 18


def test_real_sboms_mix_components_with_and_without_cpe():
    comps = [c for f in Path("data/real").glob("sbom_*.json")
             for c in json.loads(f.read_text(encoding="utf-8"))["components"]]
    assert any("cpe" in c for c in comps) and any("cpe" not in c for c in comps)


def test_demo_database_can_be_selected_with_an_environment_variable(tmp_path):
    env = {"PATCHWISE_DB": str(tmp_path / "chosen.db"), "PATH": "", "SYSTEMROOT": "C:\\Windows"}
    out = subprocess.run([sys.executable, "-c",
                          "from patchwise.db.connection import DEFAULT_DB_PATH; print(DEFAULT_DB_PATH)"],
                         capture_output=True, text=True, env=env, cwd=Path.cwd()).stdout.strip()
    assert out == str(tmp_path / "chosen.db")