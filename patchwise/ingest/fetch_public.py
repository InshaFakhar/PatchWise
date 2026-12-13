"""Download the public data (CISA KEV, NVD, FIRST EPSS) into data/real/.

    python -m patchwise.ingest.fetch_public            # downloads all three
    python -m patchwise.ingest.fetch_public --only kev

What it saves (in the formats our loaders already read):
    kev.json    the CISA KEV catalog, exactly as published
    nvd.json    the NVD CVE records (API 2.0 layout) for the CVEs in cve_list.txt, as published
    epss.csv    EPSS scores for the same CVEs, converted from the FIRST API to our CSV layout
    FETCH_INFO.json   when, from where, how many (so every number can be traced to its source)

It does NOT write to the database. Loading is a separate, visible step (patchwise.demo).
Public NVD access is rate-limited (about 5 requests per 30 seconds), so the script waits
between requests. An NVD API key is optional: put it in the environment variable
NVD_API_KEY. It is never stored in the code.
"""

import argparse
import csv
import io
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from patchwise.db.connection import PROJECT_ROOT

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"

DEFAULT_CVE_LIST = PROJECT_ROOT / "data" / "real" / "cve_list.txt"
DEFAULT_OUT_DIR = PROJECT_ROOT / "data" / "real"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
NVD_DELAY_SECONDS = 6.5           # public limit: 5 requests / 30 s
NVD_DELAY_WITH_KEY = 0.7
EPSS_BATCH = 40


class FetchError(Exception):
    """A download or its content was not usable."""


def default_get(url, headers=None, timeout=60):
    """Download one URL and return the bytes. httpx is imported here so tests do not need it."""
    import httpx
    try:
        response = httpx.get(url, headers={"User-Agent": "PatchWise-FYP/0.1", **(headers or {})},
                             timeout=timeout, follow_redirects=True)
        response.raise_for_status()
    except httpx.HTTPError as error:
        raise FetchError(f"{type(error).__name__}: {error}") from error
    return response.content


def read_cve_list(path):
    """CVE ids from a text file: one per line, '#' starts a comment. Order kept, duplicates dropped."""
    ids, seen = [], set()
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        if not CVE_RE.fullmatch(text):
            raise FetchError(f"{path} line {number}: '{text}' is not a CVE id")
        if text not in seen:
            seen.add(text)
            ids.append(text)
    return ids


def _json(content, what):
    try:
        return json.loads(content)
    except (ValueError, TypeError) as error:
        raise FetchError(f"{what}: answer is not valid JSON") from error


def fetch_kev(get, out_dir):
    content = get(KEV_URL)
    data = _json(content, "KEV")
    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise FetchError("KEV: 'vulnerabilities' list is missing or empty")
    (Path(out_dir) / "kev.json").write_bytes(content)
    return {"source": "CISA KEV", "url": KEV_URL, "records": len(entries),
            "catalog_version": data.get("catalogVersion"), "date_released": data.get("dateReleased")}


def fetch_nvd(get, cve_ids, out_dir, sleep=time.sleep, retries=3, api_key=None):
    headers = {"apiKey": api_key} if api_key else {}
    delay = NVD_DELAY_WITH_KEY if api_key else NVD_DELAY_SECONDS
    items, missing = [], []
    for position, cve_id in enumerate(cve_ids):
        if position:
            sleep(delay)
        item = None
        for attempt in range(1, retries + 1):
            try:
                data = _json(get(NVD_URL.format(cve=cve_id), headers), f"NVD {cve_id}")
                found = [v for v in data.get("vulnerabilities", [])
                         if isinstance(v, dict) and v.get("cve", {}).get("id") == cve_id]
                item = found[0] if found else None
                break
            except FetchError:
                if attempt == retries:
                    break
                sleep(delay * attempt)             # wait longer after each failure
        (items if item else missing).append(item or cve_id)
    if not items:
        raise FetchError("NVD: no CVE could be downloaded (check the internet connection)")
    document = {"format": "NVD_CVE", "version": "2.0",
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "resultsPerPage": len(items), "startIndex": 0, "totalResults": len(items),
                "vulnerabilities": items}
    (Path(out_dir) / "nvd.json").write_text(json.dumps(document, indent=1), encoding="utf-8")
    return {"source": "NVD CVE API 2.0", "url": NVD_URL, "records": len(items), "missing": missing}


def fetch_epss(get, cve_ids, out_dir):
    rows = {}
    for start in range(0, len(cve_ids), EPSS_BATCH):
        batch = cve_ids[start:start + EPSS_BATCH]
        data = _json(get(EPSS_URL.format(cves=",".join(batch))), "EPSS")
        for row in data.get("data", []) if isinstance(data, dict) else []:
            cve = row.get("cve")
            if cve in batch:
                try:
                    rows[cve] = (float(row["epss"]), float(row["percentile"]), str(row["date"]))
                except (KeyError, ValueError, TypeError):
                    continue
    if not rows:
        raise FetchError("EPSS: no scores were returned")
    score_date = max(date for _, _, date in rows.values())
    buffer = io.StringIO()
    buffer.write(f"#score_date:{score_date},source:api.first.org\n")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["cve", "epss", "percentile"])
    for cve in cve_ids:
        if cve in rows:
            writer.writerow([cve, f"{rows[cve][0]:.5f}", f"{rows[cve][1]:.5f}"])
    (Path(out_dir) / "epss.csv").write_text(buffer.getvalue(), encoding="utf-8")
    return {"source": "FIRST EPSS", "url": EPSS_URL, "records": len(rows), "score_date": score_date,
            "missing": [c for c in cve_ids if c not in rows]}


def main(argv=None, get=default_get, sleep=time.sleep):
    parser = argparse.ArgumentParser(prog="python -m patchwise.ingest.fetch_public")
    parser.add_argument("--cves", default=str(DEFAULT_CVE_LIST), help="text file with one CVE id per line")
    parser.add_argument("--out", default=str(DEFAULT_OUT_DIR), help="folder for the downloaded files")
    parser.add_argument("--only", choices=("kev", "nvd", "epss"), help="download just one source")
    args = parser.parse_args(argv)

    try:
        cve_ids = read_cve_list(args.cves)
    except (OSError, FetchError) as error:
        print(f"Error: {error}")
        return 1
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    api_key = os.environ.get("NVD_API_KEY") or None

    steps = {"kev": lambda: fetch_kev(get, out_dir),
             "nvd": lambda: fetch_nvd(get, cve_ids, out_dir, sleep=sleep, api_key=api_key),
             "epss": lambda: fetch_epss(get, cve_ids, out_dir)}
    wanted = [args.only] if args.only else ["kev", "nvd", "epss"]
    info, failed = {}, False
    for name in wanted:
        print(f"Downloading {name.upper()} ...", flush=True)
        try:
            info[name] = steps[name]()
            note = f"{info[name]['records']} records"
            if info[name].get("missing"):
                note += f"; NOT available: {', '.join(info[name]['missing'])}"
            print(f"  ok: {note}")
        except FetchError as error:
            failed = True
            print(f"  FAILED: {error}")
    if info:
        info["fetched_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        info["cve_list"] = cve_ids
        (out_dir / "FETCH_INFO.json").write_text(json.dumps(info, indent=1), encoding="utf-8")
        print(f"Saved to {out_dir}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())