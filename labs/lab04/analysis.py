"""Перевірка відповіді NVD і правило аналізу за варіантом (ЛР №4)."""

from __future__ import annotations

import copy
import math
from typing import Any

# variant -> (threshold, field, expected)
RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}


def _optional_str(container: dict[str, Any], key: str) -> str | None:
    """Повертає None, якщо ключа немає; інакше вимагає непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {key} має бути непорожнім рядком")
    return value


def _validate_score(score: Any) -> float | int:
    """baseScore: скінченне число 0-10, не bool."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError("baseScore має бути числом")
    if not math.isfinite(score) or not 0 <= score <= 10:
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    return score


def _pick_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній англійський опис або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("descriptions має бути списком")
    chosen = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("lang і value в descriptions мають бути рядками")
        if chosen is None and lang == "en" and value.strip():
            chosen = value
    return chosen


def _pick_cvss(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибирає оцінку CVSS v3.1 (перша Primary, інакше перша) або None."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("cvssMetricV31 має бути списком")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise ValueError("Елементи cvssMetricV31 мають бути об'єктами")
    selected = next((i for i in items if i.get("type") == "Primary"), items[0])
    data = selected.get("cvssData")
    if not isinstance(data, dict):
        raise ValueError("cvssData має бути об'єктом")
    version = _optional_str(data, "version")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version має дорівнювати 3.1")
    return {
        "score": _validate_score(data.get("baseScore")),
        "source": _optional_str(selected, "source"),
        "version": version,
        "vector": _optional_str(data, "vectorString"),
        "data": copy.deepcopy(data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    """
    if not isinstance(payload, dict):
        raise ValueError("Відповідь має бути об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise ValueError("vulnerabilities має бути списком із 0 або 1 елемента")
    if not vulnerabilities:
        return None
    item = vulnerabilities[0]
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        raise ValueError("Елемент має містити об'єкт cve")
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним")

    status = _optional_str(cve, "vulnStatus")
    description = _pick_description(cve)
    cvss = None
    if status is not None and status != "Rejected":
        cvss = _pick_cvss(cve)
    return {"vuln_status": status, "description": description, "cvss": cvss}


def _check_variant(variant: Any) -> tuple[float, str, str]:
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise ValueError("Номер варіанта має бути цілим числом")
    if variant not in RULES:
        raise ValueError("Номер варіанта має бути від 1 до 15")
    return RULES[variant]


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта: score >= T і cvssData[field] == expected."""
    threshold, field, expected = _check_variant(variant)
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    cvss = record["cvss"]
    if record["vuln_status"] is None or cvss is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = cvss["version"]
    report["score"] = cvss["score"]
    report["score_source"] = cvss["source"]
    report["vector"] = cvss["vector"]
    if field not in cvss["data"]:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss["data"][field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"Недопустиме значення поля {field}")
    report["observed"] = observed
    matches = cvss["score"] >= threshold and observed == expected
    report["decision"] = "review" if matches else "other"
    return report
