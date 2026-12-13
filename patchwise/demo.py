"""Build a demo database from a data folder, then run matching and show a summary.

    python -m patchwise.demo --data data/real --db data/demo.db --fresh

The data folder must contain: assets.csv, sbom_<asset_id>.json (one per asset),
kev.json, nvd.json, epss.csv. (data/real is made by the team's inventory plus
patchwise.ingest.fetch_public.) The script only uses the normal loaders, so every
check and every log entry is the same as in the web upload.

--fresh deletes the database file first. It refuses to touch a file whose name does not
contain "demo", so the main database can never be wiped by mistake.
"""

import argparse
import csv
import sys
from pathlib import Path

from patchwise import services
from patchwise.db.connection import DEFAULT_DB_PATH, PROJECT_ROOT, init_db
from patchwise.ingest.epss import load_epss
from patchwise.ingest.inventory import import_inventory
from patchwise.ingest.kev import load_kev
from patchwise.ingest.nvd import load_nvd
from patchwise.ingest.sbom import import_sbom

DEFAULT_DATA = PROJECT_ROOT / "data" / "real"
DEFAULT_DEMO_DB = PROJECT_ROOT / "data" / "demo.db"


def build(data_dir, db_path):
    """Load everything and run matching. Returns a dict of numbers for printing and tests."""
    data_dir = Path(data_dir)
    needed = ["assets.csv", "kev.json", "nvd.json", "epss.csv"]
    missing = [name for name in needed if not (data_dir / name).exists()]
    if missing:
        raise FileNotFoundError(
            f"missing in {data_dir}: {', '.join(missing)} "
            "(run: python -m patchwise.ingest.fetch_public)")
    init_db(db_path)
    reports = {"inventory": import_inventory(data_dir / "assets.csv", db_path)}
    with open(data_dir / "assets.csv", encoding="utf-8-sig", newline="") as f:
        asset_ids = [row["asset_id"].strip() for row in csv.DictReader(f)]
    reports["sbom"] = {}
    for asset_id in asset_ids:
        sbom_file = data_dir / f"sbom_{asset_id}.json"
        if sbom_file.exists():
            reports["sbom"][asset_id] = import_sbom(sbom_file, asset_id, db_path)
    reports["kev"] = load_kev(data_dir / "kev.json", db_path)
    reports["nvd"] = load_nvd(data_dir / "nvd.json", db_path)
    reports["epss"] = load_epss(data_dir / "epss.csv", db_path)
    services.run_matching(db_path)
    findings = services.list_findings(db_path)
    return {"reports": reports, "counts": services.count_by_status(findings),
            "ranked": services.list_ranked(db_path)}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m patchwise.demo")
    parser.add_argument("--data", default=str(DEFAULT_DATA))
    parser.add_argument("--db", default=str(DEFAULT_DEMO_DB))
    parser.add_argument("--fresh", action="store_true", help="delete the demo database first")
    args = parser.parse_args(argv)

    db = Path(args.db)
    if db.resolve() == Path(DEFAULT_DB_PATH).resolve() or "demo" not in db.name.lower():
        if args.fresh:
            print("Refusing --fresh: only a database whose file name contains 'demo' may be deleted.")
            return 1
    if args.fresh and db.exists():
        db.unlink()
    try:
        result = build(args.data, db)
    except FileNotFoundError as error:
        print(f"Error: {error}")
        return 1
    rep = result["reports"]
    print(f"Database: {db}")
    print(f"Assets in database: {len(services.list_assets(db))}")
    print(f"SBOMs loaded: {len(rep['sbom'])}")
    print(f"KEV records: {rep['kev'].loaded} | NVD CVEs: {rep['nvd'].loaded} | EPSS scores: {rep['epss'].loaded}")
    print("Findings by match status:", ", ".join(f"{k}: {v}" for k, v in result["counts"].items()))
    print("Top 5 by PatchWise score:")
    for item in result["ranked"][:5]:
        print(f"  #{item['rank']:<3} {item['score']:5.1f}  {item['cve_id']}  {item['component']} "
              f"{item['component_version'] or '?'}  on {item['hostname']}  [{item['status']}]")
    print("To use this database in the web app (PowerShell, same window for all three commands):")
    print(f'  $env:PATCHWISE_DB = "{db.resolve()}"')
    print("  python -m patchwise.auth create-user --username NAME --role analyst")
    print("  uvicorn patchwise.web.app:create_app --factory --reload")
    return 0


if __name__ == "__main__":
    sys.exit(main())