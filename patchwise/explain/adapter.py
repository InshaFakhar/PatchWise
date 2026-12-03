"""LLM adapter with template fallback.

`llm` is any function that takes a prompt (text) and returns text. Keeping it a plain
function means the project is not tied to one provider, and tests can use a fake one.
A real provider is plugged in later; its API key must come from an environment variable,
never from the code.

explain() returns {"text", "source": "llm" | "template", "fallback_reason"}.
The text is ALWAYS validated before it is used, so the LLM can never put an invented
number on the screen.
"""

from patchwise.explain.template import template_explanation
from patchwise.explain.validator import validate_explanation


def build_prompt(item):
    """A constrained prompt: only stored facts, and strict rules."""
    lines = [
        "You explain a vulnerability priority that has ALREADY been calculated.",
        "Rules: use only the numbers below, do not calculate or invent any number or score,",
        "mention all five factors (CVSS, EPSS, KEV, Criticality, Exposure), write 3 to 5 sentences.",
        "",
        f"Rank: {item['rank']}",
        f"Priority score: {item['score']:.1f} out of 100",
        f"CVE: {item.get('cve_id')}",
        f"Software: {item.get('component')} {item.get('component_version') or '(version unknown)'}",
        f"Asset: {item.get('hostname') or item.get('asset_id')}",
    ]
    for name, f in item["factors"].items():
        known = "unknown" if f["unknown"] else f["raw"]
        lines.append(f"{name}: value {known}, weight {f['weight']:.1f}, points {f['points']:.1f}")
    return "\n".join(lines)


def explain(item, llm=None):
    reason = None
    if llm is not None:
        try:
            text = llm(build_prompt(item))
        except Exception as error:                      # network, quota, timeout, anything
            reason = f"llm error: {type(error).__name__}"
        else:
            problems = validate_explanation(text, item)
            if not problems:
                return {"text": text.strip(), "source": "llm", "fallback_reason": None}
            reason = "validation failed: " + "; ".join(problems[:3])
    return {"text": template_explanation(item), "source": "template", "fallback_reason": reason}