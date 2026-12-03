"""Check an explanation text against the stored ranking numbers.

An explanation is accepted only if:
  1. every number in it is one of the stored values (rank, score, raw values, weights, points),
  2. every CVE id in it is the finding's own CVE,
  3. it mentions all five factors,
  4. it does not claim ransomware use when the data does not say so.

validate_explanation returns a list of problems. Empty list = accepted.
It is deliberately strict: a wrong-but-plausible number is exactly what we must catch.
"""

import re

from patchwise.ranking.scoring import FACTORS, FACTOR_LABELS

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_NUMBER = re.compile(r"(?<![\w.])\d+(?:\.\d+)?")


def allowed_numbers(item):
    """All numbers an explanation may quote, each at 0, 1 and 2 decimals (and as percent)."""
    base = [item["rank"], item["score"]]
    if item.get("cvss_rank") is not None:
        base.append(item["cvss_rank"])
    for name in FACTORS:
        f = item["factors"][name]
        base += [f["weight"], f["points"]]
        if isinstance(f["raw"], (int, float)) and not isinstance(f["raw"], bool):
            base += [f["raw"], f["raw"] * 100]          # 0.80 may be written as 80 (%)
    base.append(100)                                     # "out of 100"
    allowed = set()
    for value in base:
        for digits in (0, 1, 2):
            allowed.add(round(float(value), digits))
    return allowed


def _strip_identifiers(text, item):
    """Remove names that contain digits (host-01, 2.3.1, A001) so they are not read as numbers."""
    for key in ("hostname", "asset_id", "component", "component_version", "cve_id"):
        value = item.get(key)
        if value:
            text = text.replace(str(value), " ")
    return _CVE.sub(" ", text)


def validate_explanation(text, item):
    if not isinstance(text, str) or not text.strip():
        return ["explanation is empty"]
    problems = []
    for found in {m.upper() for m in _CVE.findall(text)}:
        if found != str(item.get("cve_id", "")).upper():
            problems.append(f"mentions a different CVE: {found}")
    allowed = allowed_numbers(item)
    for token in _NUMBER.findall(_strip_identifiers(text, item)):
        if float(token) not in allowed:
            problems.append(f"number {token} is not a stored value")
    lowered = text.lower()
    for name in FACTORS:
        if FACTOR_LABELS[name].lower() not in lowered:
            problems.append(f"does not mention {FACTOR_LABELS[name]}")
    if "ransomware" in lowered and item.get("known_ransomware_use") != "Known":
        problems.append("claims ransomware use that the data does not state")
    return problems