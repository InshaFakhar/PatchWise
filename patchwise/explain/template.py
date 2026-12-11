"""Template explanation: plain sentences filled with the stored ranking numbers.

Input is one item from ranking.rank_findings(): it has rank, score and factors
(raw value, weight and points for each factor). We only READ these numbers.
"""

from patchwise.ranking.scoring import FACTORS, FACTOR_LABELS


def _num(x):
    return f"{x:.1f}"


def _factor_sentence(name, f):
    label = FACTOR_LABELS[name]
    weight, points = _num(f["weight"]), _num(f["points"])
    if f["unknown"]:
        return f"{label}: not available, so it gave {points} of {weight} points (no value was guessed)."
    raw = f["raw"]
    if name == "kev":
        return (f"KEV: {'listed' if raw else 'not listed'} in CISA's Known Exploited Vulnerabilities "
                f"catalog, giving {points} of {weight} points.")
    if name == "cvss":
        return f"CVSS: severity score {raw}, giving {points} of {weight} points."
    if name == "epss":
        return f"EPSS: exploitation probability {raw}, giving {points} of {weight} points."
    if name == "criticality":
        return f"Criticality: the asset is rated {raw}, giving {points} of {weight} points."
    return f"Exposure: the asset is {raw}, giving {points} of {weight} points."


def template_explanation(item):
    """The explanation text for one ranked finding."""
    where = f"{item.get('component', '?')} {item.get('component_version') or '(version unknown)'}"
    host = item.get("hostname") or item.get("asset_id") or "?"
    parts = [f"Rank {item['rank']} with a priority score of {_num(item['score'])} out of 100: "
             f"{item.get('cve_id', '?')} in {where} on {host}."]
    ordered = sorted(FACTORS, key=lambda n: -item["factors"][n]["points"])
    parts += [_factor_sentence(n, item["factors"][n]) for n in ordered]
    if item.get("known_ransomware_use") == "Known":
        parts.append("CISA marks this vulnerability as used in ransomware campaigns.")
    if item.get("status"):
        parts.append(f"Match status: {str(item['status']).replace('_', ' ')}.")
    if item.get("cvss_rank") is not None:
        parts.append(f"For comparison, ranking by CVSS alone would place it at {item['cvss_rank']}.")
    return " ".join(parts)