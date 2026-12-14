"""Shared service layer (PD-14). (Built progressively from Phase 4.)

Both the CLI and the FastAPI web interface call the functions defined here,
so the application logic is written once. Web routes stay thin.
"""

import tempfile
from pathlib import Path

from patchwise.db.connection import get_connection, init_db
from patchwise.ingest.inventory import import_inventory
from patchwise.ingest.sbom import import_sbom
from patchwise.matching import matcher
from patchwise.explain import adapter as explainer
from patchwise.export import reports
from patchwise.ranking import analysis, scoring
from patchwise.review import decisions, queue as review_queue

MAX_UPLOAD_BYTES = 1_000_000  # 1 MB is plenty for our CSV / SBOM files


# ---------- reading data ----------

def list_assets(db_path=None):
    """All assets, each with the number of components it has."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT a.asset_id, a.hostname, a.asset_type, a.criticality,
                   a.exposure, a.environment,
                   COUNT(c.component_id) AS component_count
            FROM assets a
            LEFT JOIN components c ON c.asset_id = a.asset_id
            GROUP BY a.asset_id
            ORDER BY a.asset_id
            """
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_asset(asset_id, db_path=None):
    """One asset plus its components, or None if the asset does not exist."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM assets WHERE asset_id = ?", (asset_id,)
        ).fetchone()
        if row is None:
            return None
        asset = dict(row)
        comps = conn.execute(
            "SELECT name, version, vendor, purl FROM components "
            "WHERE asset_id = ? ORDER BY name, version",
            (asset_id,),
        ).fetchall()
        asset["components"] = [dict(c) for c in comps]
        return asset
    finally:
        conn.close()


# ---------- matching and findings ----------

def run_matching(db_path=None):
    """Recompute all matches. Returns the number of matches per status."""
    return matcher.run_matching(db_path).counts


def list_findings(db_path=None):
    """Every match with its asset, component and public signals (KEV, EPSS, CVSS).

    Sorted by how sure the match is (confirmed first), then asset, then CVE.
    NOTE: this is NOT the priority ranking. The ranking engine comes later.
    """
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT m.match_id, m.component_id, m.status, m.name_evidence, m.version_evidence, m.reason,
                   a.asset_id, a.hostname, a.criticality, a.exposure,
                   c.name AS component, c.version AS component_version,
                   v.cve_id, v.cvss_score, v.cvss_version,
                   (k.cve_id IS NOT NULL) AS in_kev,
                   k.known_ransomware_use, k.due_date AS kev_due_date,
                   e.epss_score
            FROM matches m
            JOIN components c ON c.component_id = m.component_id
            JOIN assets a ON a.asset_id = c.asset_id
            JOIN cves v ON v.cve_id = m.cve_id
            LEFT JOIN kev k ON k.cve_id = m.cve_id
            LEFT JOIN epss e ON e.cve_id = m.cve_id
            ORDER BY CASE m.status WHEN 'confirmed' THEN 1 WHEN 'probable' THEN 2
                                   WHEN 'uncertain' THEN 3 ELSE 4 END,
                     a.asset_id, v.cve_id, c.name, m.match_id
            """
        ).fetchall()
        findings = [dict(r) for r in rows]
        for f in findings:
            f["in_kev"] = bool(f["in_kev"])
        return findings
    finally:
        conn.close()


def count_by_status(findings):
    """{'confirmed': 3, 'probable': 2, ...} (all four keys always present)."""
    counts = {s: 0 for s in matcher.STATUS_ORDER}
    for f in findings:
        counts[f["status"]] += 1
    return counts


# ---------- ranking ----------

def list_ranked(db_path=None, config=None):
    """Findings with a priority score, its breakdown and the CVSS-only rank (best first).

    'rank' comes from the PatchWise score, 'cvss_rank' from CVSS alone (the baseline).
    """
    cfg = config if config is not None else scoring.get_config()
    findings = list_findings(db_path)
    ranked = scoring.rank_findings(findings, cfg)
    baseline = {f["match_id"]: f["cvss_rank"] for f in scoring.rank_cvss_only(findings)}
    for item in ranked:
        item["cvss_rank"] = baseline[item["match_id"]]
    return ranked


def list_ranked_explained(db_path=None, config=None, llm=None):
    """list_ranked() plus an 'explanation' for each item: {"text", "source", "fallback_reason"}.

    The explanation only DESCRIBES the stored rank/score/factors; it never changes them.
    llm=None means the template explanation (always available, works offline).
    """
    ranked = list_ranked(db_path, config)
    for item in ranked:
        item["explanation"] = explainer.explain(item, llm=llm)
    return ranked


def weight_shares(config=None):
    """[('CVSS', 20.0), ('EPSS', 25.0), ...]: the weights as percentages, in display order."""
    shares = scoring.weight_shares(config)
    return [(scoring.FACTOR_LABELS[f], shares[f]) for f in scoring.FACTORS]


def sensitivity_report(db_path=None, config=None):
    """How much does the ranking change if one weight changes by +/-50 percent?"""
    cfg = config if config is not None else scoring.get_config()
    return analysis.sensitivity(list_findings(db_path), cfg)


# ---------- findings page and finding detail page ----------

FACTOR_COLOURS = {"cvss": "#6366f1", "epss": "#f97316", "kev": "#ef4444",
                  "criticality": "#14b8a6", "exposure": "#3b82f6"}
NEEDS_CHECK = ("probable", "uncertain", "insufficient_data")

# Priority bands are only a DISPLAY label for the PatchWise score (0-100). They use the same
# cut-offs as the dashboard's "score band" chart. The cut-offs are our own initial choice
# (not validated); the score, the rank and the ranking formula are never touched by them.
PRIORITY_ORDER = ("critical", "high", "medium", "low")
PRIORITY_LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
PRIORITY_RANGES = {"critical": "score 90-100", "high": "score 70-89", "medium": "score 50-69", "low": "score below 50"}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "unknown")
REVIEW_ORDER = ("undecided", "accept", "bump", "defer")


def priority_of(score):
    return ("critical" if score >= 90 else "high" if score >= 70
            else "medium" if score >= 50 else "low")


def severity_of(cvss):
    """Standard CVSS v3 qualitative rating of the CVSS base score (None -> 'unknown')."""
    if cvss is None:
        return "unknown"
    return ("critical" if cvss >= 9.0 else "high" if cvss >= 7.0
            else "medium" if cvss >= 4.0 else "low")


_REVIEW_RANK = {"bump": 0, "undecided": 1, "accept": 2, "defer": 3}
SORTS = {
    "rank": ("PatchWise rank (priority)", lambda f: f["rank"]),
    "cvss": ("CVSS (high first)", lambda f: (f["cvss_score"] is None, -(f["cvss_score"] or 0), f["rank"])),
    "epss": ("EPSS (high first)", lambda f: (f["epss_score"] is None, -(f["epss_score"] or 0), f["rank"])),
    "kev": ("CISA KEV first", lambda f: (not f["in_kev"], f["rank"])),
    "asset": ("Asset name", lambda f: (f["hostname"], f["rank"])),
    "cve": ("CVE ID", lambda f: (f["cve_id"], f["rank"])),
    "review": ("Review status", lambda f: (_REVIEW_RANK[f["review"]], f["rank"])),
}
PER_PAGE = 20


def _latest_by_finding(db_path):
    conn = get_connection(db_path)
    try:
        return decisions.latest_decisions(conn)
    finally:
        conn.close()


def _annotated(db_path):
    """The ranking plus display-only labels (priority, severity, review). Rank/score untouched."""
    ranked = list_ranked(db_path)
    latest = _latest_by_finding(db_path)
    for f in ranked:
        f["priority"] = priority_of(f["score"])
        f["severity"] = severity_of(f["cvss_score"])
        d = latest.get((f["component_id"], f["cve_id"]))
        f["review"] = d["action"] if d else "undecided"
        f["review_by"] = d["analyst_name"] if d else None
    return ranked


def _choice(value, allowed):
    return value if value in allowed else ""


def findings_view(db_path=None, status="", kev="", q="", sort="rank", priority="", severity="",
                  review="", asset="", cve="", page=1):
    """Findings with their PatchWise rank, filtered and sorted for the Findings page.

    Filtering and sorting only change what is SHOWN. The rank and score of a finding
    never change here (they come from the ranking engine).
    status:   one match status (match confidence), or "check" (= probable, uncertain, insufficient data).
    kev:      "yes" shows only findings listed in CISA KEV.
    priority: critical / high / medium / low (display band of the score).
    severity: critical / high / medium / low / unknown (CVSS rating).
    review:   undecided / accept / bump / defer (latest analyst decision).
    asset:    an asset_id.   cve: part of a CVE ID.   q: text searched in CVE, hostname and software.
    """
    everything = _annotated(db_path)
    counts = count_by_status(everything)
    asset_choices = sorted({(f["asset_id"], f["hostname"]) for f in everything}, key=lambda t: t[1])
    status = status if status in matcher.STATUS_ORDER or status == "check" else ""
    kev = "yes" if kev == "yes" else ""
    sort = sort if sort in SORTS else "rank"
    priority = _choice(priority, PRIORITY_ORDER)
    severity = _choice(severity, SEVERITY_ORDER)
    review = _choice(review, REVIEW_ORDER)
    asset = asset if asset in {a for a, _ in asset_choices} else ""
    q = (q or "").strip()[:100]
    cve = (cve or "").strip()[:40]

    rows = everything
    if status == "check":
        rows = [f for f in rows if f["status"] in NEEDS_CHECK]
    elif status:
        rows = [f for f in rows if f["status"] == status]
    if kev:
        rows = [f for f in rows if f["in_kev"]]
    if priority:
        rows = [f for f in rows if f["priority"] == priority]
    if severity:
        rows = [f for f in rows if f["severity"] == severity]
    if review:
        rows = [f for f in rows if f["review"] == review]
    if asset:
        rows = [f for f in rows if f["asset_id"] == asset]
    if cve:
        rows = [f for f in rows if cve.lower() in f["cve_id"].lower()]
    if q:
        needle = q.lower()
        rows = [f for f in rows if needle in f["cve_id"].lower() or needle in f["hostname"].lower()
                or needle in f["component"].lower()]
    rows = sorted(rows, key=SORTS[sort][1])

    try:
        page = int(page)
    except (TypeError, ValueError):
        page = 1
    pages = max(1, -(-len(rows) // PER_PAGE))
    page = min(max(page, 1), pages)
    page_rows = rows[(page - 1) * PER_PAGE: page * PER_PAGE]
    active = {k: v for k, v in (("q", q), ("cve", cve), ("priority", priority), ("severity", severity),
                                ("status", status), ("review", review), ("kev", kev), ("asset", asset)) if v}
    return {"rows": rows, "page_rows": page_rows, "page": page, "pages": pages, "per_page": PER_PAGE,
            "counts": counts, "total": len(everything), "shown": len(rows),
            "status": status, "kev": kev, "q": q, "sort": sort, "priority": priority,
            "severity": severity, "review": review, "asset": asset, "cve": cve,
            "sort_choices": [(k, v[0]) for k, v in SORTS.items()],
            "asset_choices": asset_choices, "active": active,
            "priority_counts": {p: sum(1 for f in everything if f["priority"] == p) for p in PRIORITY_ORDER},
            "review_counts": {r: sum(1 for f in everything if f["review"] == r) for r in REVIEW_ORDER},
            "severity_counts": {v: sum(1 for f in everything if f["severity"] == v) for v in SEVERITY_ORDER},
            "kev_count": sum(1 for f in everything if f["in_kev"]),
            "filtered": bool(active)}


def findings_csv(db_path=None, **filters):
    """The currently filtered Findings list as CSV (same filters as the page). Read-only export."""
    import csv, io
    rows = findings_view(db_path, **filters)["rows"]
    cols = ["patchwise_rank", "score", "priority", "cve_id", "cvss", "severity", "epss", "in_kev",
            "ransomware_use", "match_status", "review_status", "asset", "software", "version"]
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(cols)
    for f in rows:
        w.writerow([reports.csv_safe(v) for v in (
            f["rank"], round(f["score"], 1), f["priority"], f["cve_id"],
            "" if f["cvss_score"] is None else f["cvss_score"], f["severity"],
            "" if f["epss_score"] is None else f["epss_score"], "yes" if f["in_kev"] else "no",
            f["known_ransomware_use"] or "", f["status"], f["review"], f["hostname"],
            f["component"], f["component_version"] or "")])
    return out.getvalue()


def _raw_text(name, raw):
    if name == "kev":
        return "listed in CISA KEV" if raw else "not listed"
    if raw is None:
        return "unknown"
    if name == "cvss":
        return f"{raw:.1f} out of 10"
    if name == "epss":
        return f"{raw:.4f} (chance of exploitation in 30 days)"
    return str(raw)


def get_finding(match_id, db_path=None):
    """Everything the Finding detail page shows, or None if there is no such finding."""
    item = next((f for f in list_ranked_explained(db_path) if f["match_id"] == match_id), None)
    if item is None:
        return None
    total = max(sum(v["weight"] for v in item["factors"].values()), 1e-9)
    parts, x = [], 0.0
    for name in scoring.FACTORS:
        v = item["factors"][name]
        width = v["points"] / total * 100
        parts.append({"name": name, "label": scoring.FACTOR_LABELS[name],
                      "raw": _raw_text(name, v["raw"]), "unknown": v["unknown"],
                      "points": v["points"], "max_points": v["weight"],
                      "colour": FACTOR_COLOURS[name],
                      "x": round(x, 2), "width": round(width, 2)})
        x += width
    biggest = max((p for p in parts if not p["unknown"]), key=lambda p: p["points"], default=None)
    conn = get_connection(db_path)
    try:
        latest = decisions.latest_decisions(conn).get((item["component_id"], item["cve_id"]))
    finally:
        conn.close()
    history = [d for d in list_audit(db_path)
               if d["component_id"] == item["component_id"] and d["cve_id"] == item["cve_id"]]
    item["priority"] = priority_of(item["score"])
    item["severity"] = severity_of(item["cvss_score"])
    return {"f": item, "parts": parts, "biggest": biggest, "decision": latest, "history": history,
            "needs_check": item["status"] in NEEDS_CHECK, **_finding_facts(item, db_path)}


def _finding_facts(item, db_path):
    """Stored public data and software details for one finding (read only, nothing invented)."""
    conn = get_connection(db_path)
    try:
        cve = conn.execute("SELECT * FROM cves WHERE cve_id = ?", (item["cve_id"],)).fetchone()
        kev = conn.execute("SELECT * FROM kev WHERE cve_id = ?", (item["cve_id"],)).fetchone()
        epss = conn.execute("SELECT * FROM epss WHERE cve_id = ?", (item["cve_id"],)).fetchone()
        comp = conn.execute("SELECT * FROM components WHERE component_id = ?", (item["component_id"],)).fetchone()
        match = conn.execute("SELECT affected_cpe FROM matches WHERE match_id = ?", (item["match_id"],)).fetchone()
        row = None
        if match and match["affected_cpe"]:
            row = conn.execute("SELECT * FROM cve_affected_products WHERE cve_id = ? AND cpe_criteria = ?",
                               (item["cve_id"], match["affected_cpe"])).fetchone()
        asset = conn.execute("SELECT * FROM assets WHERE asset_id = ?", (item["asset_id"],)).fetchone()
    finally:
        conn.close()
    return {"cve": dict(cve) if cve else None, "kev": dict(kev) if kev else None,
            "epss": dict(epss) if epss else None, "component": dict(comp) if comp else None,
            "asset": dict(asset) if asset else None,
            "affected_range": matcher.describe_range(dict(row)) if row else None,
            "affected_cpe": match["affected_cpe"] if match else None}


# ---------- dashboard ----------

def _bars(pairs, top=None):
    """[(label, value), ...] -> [{'label', 'value', 'pct'}] where pct is the bar width (0-100)."""
    biggest = max((v for _, v in pairs), default=0)
    return [{"label": label, "value": value, "pct": round(100 * value / biggest) if biggest else 0}
            for label, value in (pairs[:top] if top else pairs)]


STATUS_COLOURS = ["#1f9d6b", "#3b82f6", "#f59e0b", "#94a3b8"]      # confirmed, probable, uncertain, insufficient
BAND_COLOURS = ["#dc2626", "#f97316", "#eab308", "#60a5fa"]        # 90-100, 70-89, 50-69, below 50
DECISION_COLOURS = ["#1f9d6b", "#f97316", "#94a3b8", "#cbd5e1"]    # accept, bump, defer, undecided


def _donut(bars, colours):
    """Turn [{'label','value'}] into donut-chart slices.

    The SVG circle has radius 15.9155, so its circumference is exactly 100. A slice
    therefore needs only its percentage (dash) and where it starts (offset); the browser
    draws it. Plain arithmetic, no chart library.
    """
    total = sum(b["value"] for b in bars)
    slices, used = [], 0.0
    for b, colour in zip(bars, colours):
        pct = 100 * b["value"] / total if total else 0
        slices.append({"label": b["label"], "value": b["value"], "pct": round(pct, 1), "colour": colour,
                       "dash": round(pct, 3), "gap": round(100 - pct, 3), "offset": round(25 - used, 3)})
        used += pct
    return {"total": total, "slices": slices}


def dashboard_summary(db_path=None):
    """Numbers for the dashboard page. Only counts what is stored; nothing is estimated."""
    assets = list_assets(db_path)
    ranked = list_ranked(db_path)
    queue = list_queue(db_path)
    statuses = count_by_status(ranked)
    per_asset = {}
    for f in ranked:
        per_asset[f["hostname"]] = per_asset.get(f["hostname"], 0) + 1
    bands = {"90-100": 0, "70-89": 0, "50-69": 0, "below 50": 0}
    for f in ranked:
        key = ("90-100" if f["score"] >= 90 else "70-89" if f["score"] >= 70
               else "50-69" if f["score"] >= 50 else "below 50")
        bands[key] += 1
    counts = review_queue.queue_counts(queue)
    status_bars = _bars([(k.replace("_", " "), v) for k, v in statuses.items()])
    band_bars = _bars(list(bands.items()))
    decision_bars = _bars([("accept", counts["accept"]), ("bump", counts["bump"]),
                           ("defer", counts["defer"]), ("undecided", counts["undecided"])])
    annotated = _annotated(db_path)
    priority_counts = {p: sum(1 for f in annotated if f["priority"] == p) for p in PRIORITY_ORDER}
    attention = [f for f in annotated if f["review"] == "undecided"][:6]
    recent = list_audit(db_path)[:5]
    return {
        "priority_counts": priority_counts,
        "attention": attention,
        "recent_decisions": recent,
        "data_sources": data_sources(db_path),
        "ransomware": sum(1 for f in annotated if f["in_kev"] and f["known_ransomware_use"] == "Known"),
        "status_donut": _donut(status_bars, STATUS_COLOURS),
        "band_donut": _donut(band_bars, BAND_COLOURS),
        "decision_donut": _donut(decision_bars, DECISION_COLOURS),
        "assets": len(assets),
        "components": sum(a["component_count"] for a in assets),
        "findings": len(ranked),
        "in_kev": sum(1 for f in ranked if f["in_kev"]),
        "needs_check": statuses["probable"] + statuses["uncertain"] + statuses["insufficient_data"],
        "undecided": counts["undecided"],
        "status_bars": status_bars,
        "top_bars": _bars([(f"{f['cve_id']} / {f['component']} @ {f['hostname']}", round(f["score"], 1)) for f in ranked], top=10),
        "asset_bars": _bars(sorted(per_asset.items(), key=lambda kv: (-kv[1], kv[0]))),
        "band_bars": band_bars,
        "decision_bars": decision_bars,
    }


# ---------- review (Accept / Bump / Defer), audit, export ----------

def record_decision(component_id, cve_id, action, reason, analyst, db_path=None, user_id=None):
    """Save one analyst decision. Raises ValueError with a clear message if it is not valid."""
    cid, cve_id, action, reason, analyst = decisions.validate_decision(
        component_id, cve_id, action, reason, analyst)
    finding = next((f for f in list_ranked(db_path)
                    if f["component_id"] == cid and f["cve_id"] == cve_id), None)
    if finding is None:
        raise ValueError("this finding is not in the current results (run matching first)")
    conn = get_connection(db_path)
    try:
        with conn:
            decision_id = decisions.add_decision(
                conn, cid, cve_id, action, reason, analyst,
                rank=finding["rank"], score=finding["score"], analyst_user_id=user_id)
    finally:
        conn.close()
    return decision_id


def list_queue(db_path=None, config=None):
    """The ranking with the analyst's decisions applied (bumped first, deferred last)."""
    ranked = list_ranked(db_path, config)
    conn = get_connection(db_path)
    try:
        latest = decisions.latest_decisions(conn)
    finally:
        conn.close()
    return review_queue.build_queue(ranked, latest)


def queue_counts(queue):
    return review_queue.queue_counts(queue)


def list_audit(db_path=None):
    """Every decision ever made, newest first."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        return decisions.list_decisions(conn)
    finally:
        conn.close()


def export_queue_csv(db_path=None):
    return reports.queue_to_csv(list_queue(db_path))


def export_queue_markdown(db_path=None, generated_at=None):
    from datetime import datetime, timezone
    stamp = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    return reports.queue_to_markdown(list_queue(db_path), weight_shares(), stamp)


# ---------- data sources, reports page, asset page ----------

def data_sources(db_path=None):
    """Latest load of each public data source from the fetch log, plus record counts."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        out = []
        for name, table in (("NVD", "cves"), ("KEV", "kev"), ("EPSS", "epss")):
            n = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            log = conn.execute("SELECT * FROM data_fetch_log WHERE source = ? ORDER BY log_id DESC LIMIT 1",
                               (name,)).fetchone()
            out.append({"source": name, "records": n, "log": dict(log) if log else None})
        return out
    finally:
        conn.close()


def reports_summary(db_path=None):
    """Numbers for the Reports page. Everything is counted from stored data."""
    annotated = _annotated(db_path)
    queue = list_queue(db_path)
    per_asset = {}
    for f in annotated:
        e = per_asset.setdefault(f["asset_id"], {"asset_id": f["asset_id"], "hostname": f["hostname"],
                                                   "criticality": f["criticality"], "exposure": f["exposure"],
                                                   "findings": 0, "top_score": 0.0, "kev": 0})
        e["findings"] += 1
        e["top_score"] = max(e["top_score"], f["score"])
        e["kev"] += 1 if f["in_kev"] else 0
    undecided_urgent = [f for f in annotated if f["review"] == "undecided" and f["priority"] in ("critical", "high")]
    return {
        "total": len(annotated),
        "priority_counts": {p: sum(1 for f in annotated if f["priority"] == p) for p in PRIORITY_ORDER},
        "status_counts": count_by_status(annotated),
        "review_counts": review_queue.queue_counts(queue),
        "kev": sum(1 for f in annotated if f["in_kev"]),
        "ransomware": sum(1 for f in annotated if f["in_kev"] and f["known_ransomware_use"] == "Known"),
        "needs_check": sum(1 for f in annotated if f["status"] in NEEDS_CHECK),
        "undecided_urgent": undecided_urgent,
        "top_assets": sorted(per_asset.values(), key=lambda e: (-e["top_score"], e["hostname"]))[:8],
        "shortlist": annotated[:10],
        "data_sources": data_sources(db_path),
        "weights": weight_shares(),
        "decisions": len(list_audit(db_path)),
    }


def asset_findings(asset_id, db_path=None):
    """The findings of one asset, best PatchWise rank first (for the asset page)."""
    return [f for f in _annotated(db_path) if f["asset_id"] == asset_id]


# ---------- uploads ----------

def _where(position):
    """Turn an error position into text: 3 -> 'line 3', 'component #2' stays."""
    return f"line {position}" if isinstance(position, int) else str(position)


def _view(title, stats, errors):
    """A plain dict the report page can show (keeps HTML out of this layer)."""
    return {
        "title": title,
        "has_errors": bool(errors),
        "stats": stats,
        "errors": [(_where(pos), msg) for pos, msg in errors],
    }


def _run_on_temp_file(content, suffix, runner):
    """Save uploaded bytes to a temp file with OUR name, run the importer on it.

    We never use the uploaded file's own name (it could contain '../' tricks).
    """
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"upload{suffix}"
        path.write_bytes(content)
        return runner(path)


def import_inventory_upload(content, db_path=None):
    title = "Inventory import report"
    if len(content) > MAX_UPLOAD_BYTES:
        return _view(title, [], [("file", "file is too large (max 1 MB)")])
    try:
        report = _run_on_temp_file(content, ".csv", lambda p: import_inventory(p, db_path))
    except UnicodeDecodeError:
        return _view(title, [], [("file", "file is not valid UTF-8 text")])
    stats = [
        ("Rows read", report.total_rows),
        ("Valid", len(report.valid_rows)),
        ("Added", report.added),
        ("Updated", report.updated),
        ("Rejected", len(report.errors)),
    ]
    return _view(title, stats, report.errors)


def import_sbom_upload(content, asset_id, db_path=None):
    asset_id = (asset_id or "").strip()
    title = f"SBOM import report (asset {asset_id})"
    if not asset_id:
        return _view(title, [], [("file", "please choose an asset")])
    if len(content) > MAX_UPLOAD_BYTES:
        return _view(title, [], [("file", "file is too large (max 1 MB)")])
    try:
        report = _run_on_temp_file(
            content, ".json", lambda p: import_sbom(p, asset_id, db_path)
        )
    except UnicodeDecodeError:
        return _view(title, [], [("file", "file is not valid UTF-8 text")])
    stats = [
        ("Components read", report.total_components),
        ("Valid", len(report.valid)),
        ("Added", report.added),
        ("Already present", report.skipped_existing),
        ("Rejected", len(report.errors)),
    ]
    return _view(title, stats, report.errors)