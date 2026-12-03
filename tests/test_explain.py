import copy

from patchwise.explain.adapter import build_prompt, explain
from patchwise.explain.template import template_explanation
from patchwise.explain.validator import validate_explanation
from patchwise.ranking import scoring

FINDINGS = [
    {"match_id": 1, "cve_id": "CVE-2099-0001", "asset_id": "A001", "hostname": "web-prod-01",
     "component": "examplelib", "component_version": "2.3.1", "status": "confirmed",
     "cvss_score": 9.8, "epss_score": 0.80, "in_kev": 1, "known_ransomware_use": "Known",
     "criticality": "High", "exposure": "Internet-facing"},
    {"match_id": 2, "cve_id": "CVE-2099-0002", "asset_id": "A002", "hostname": "db-prod-01",
     "component": "samplehttpd", "component_version": "5.1.0", "status": "probable",
     "cvss_score": None, "epss_score": 0.05, "in_kev": 0, "known_ransomware_use": "Unknown",
     "criticality": "Critical", "exposure": "Internal"},
]


def ranked():
    items = scoring.rank_findings(FINDINGS)
    cvss_only = {f["match_id"]: f["cvss_rank"] for f in scoring.rank_cvss_only(FINDINGS)}
    for item in items:
        item["cvss_rank"] = cvss_only[item["match_id"]]
    return items


def test_template_cites_the_stored_numbers_and_all_five_factors():
    first = ranked()[0]
    text = template_explanation(first)
    assert f"{first['score']:.1f}" in text and "CVE-2099-0001" in text
    for label in ("CVSS", "EPSS", "KEV", "Criticality", "Exposure"):
        assert label in text
    assert "ransomware" in text and "CVSS alone" in text


def test_template_output_always_passes_the_validator():
    for item in ranked():
        assert validate_explanation(template_explanation(item), item) == []


def test_unknown_factor_is_stated_not_invented():
    unknown = [i for i in ranked() if i["cve_id"] == "CVE-2099-0002"][0]
    text = template_explanation(unknown)
    assert "CVSS: not available" in text and "no value was guessed" in text
    assert "ransomware" not in text.lower()


def test_changing_a_factor_changes_rank_and_explanation():
    before = ranked()
    changed = copy.deepcopy(FINDINGS)
    changed[1]["in_kev"] = 1            # the second finding becomes dangerous ...
    changed[1]["epss_score"] = 0.99
    changed[0]["in_kev"] = 0            # ... and the first one becomes much less so
    changed[0]["epss_score"] = 0.01
    after = scoring.rank_findings(changed)
    assert [i["cve_id"] for i in after][0] == "CVE-2099-0002"           # rank really changed
    old = template_explanation([i for i in before if i["cve_id"] == "CVE-2099-0002"][0])
    new = template_explanation(after[0])
    assert old != new and "KEV: listed" in new and "KEV: not listed" in old


def test_validator_rejects_an_invented_score():
    item = ranked()[0]
    fake = template_explanation(item).replace(f"{item['score']:.1f}", "99.9")
    assert any("99.9" in p for p in validate_explanation(fake, item))


def test_validator_rejects_wrong_cve_missing_factor_and_false_ransomware_claim():
    item = ranked()[1]
    text = template_explanation(item)
    assert validate_explanation(text.replace("CVE-2099-0002", "CVE-2020-9999"), item)
    assert validate_explanation(text.replace("Exposure", "Reach"), item)
    assert validate_explanation(text + " It is used in ransomware.", item)
    assert validate_explanation("", item) and validate_explanation(None, item)


def test_names_with_digits_are_not_mistaken_for_numbers():
    item = ranked()[0]
    assert validate_explanation(template_explanation(item), item) == []     # web-prod-01, 2.3.1


def test_epss_may_be_written_as_a_percentage():
    item = ranked()[0]
    text = template_explanation(item).replace("probability 0.8,", "probability 80%,")
    assert validate_explanation(text, item) == []


def test_adapter_uses_a_valid_llm_answer():
    item = ranked()[0]
    good = template_explanation(item) + " "
    result = explain(item, llm=lambda prompt: good)
    assert result["source"] == "llm" and result["fallback_reason"] is None


def test_adapter_falls_back_when_llm_invents_a_number():
    item = ranked()[0]
    bad = template_explanation(item).replace(f"{item['score']:.1f}", "88.8")
    result = explain(item, llm=lambda prompt: bad)
    assert result["source"] == "template" and "validation failed" in result["fallback_reason"]
    assert "88.8" not in result["text"]


def test_adapter_falls_back_when_llm_fails_or_is_absent():
    item = ranked()[0]

    def broken(prompt):
        raise TimeoutError("no network")

    r = explain(item, llm=broken)
    assert r["source"] == "template" and r["fallback_reason"] == "llm error: TimeoutError"
    r = explain(item)
    assert r["source"] == "template" and r["fallback_reason"] is None


def test_prompt_contains_only_stored_facts_and_the_rules():
    item = ranked()[0]
    prompt = build_prompt(item)
    assert "do not calculate or invent" in prompt and f"Rank: {item['rank']}" in prompt
    assert "CVE-2099-0001" in prompt and "kev: value True" in prompt


def test_explanation_does_not_change_the_item():
    item = ranked()[0]
    snapshot = copy.deepcopy(item)
    explain(item)
    assert item == snapshot