import copy
import math

import pytest

from labs.lab04 import analysis

CVE = "CVE-2099-10001"
VARIANT = 4  # score >= 8.0 і userInteraction == NONE


def make_payload(
    score=9.8, ui="NONE", status="Analyzed", metrics=..., descriptions=...
):
    cvss_data = {"version": "3.1", "baseScore": score, "userInteraction": ui}
    if metrics is ...:
        metrics = {
            "cvssMetricV31": [
                {"source": "nvd@nist.gov", "type": "Primary", "cvssData": cvss_data}
            ]
        }
    cve = {"id": CVE, "metrics": metrics}
    if status is not None:
        cve["vulnStatus"] = status
    if descriptions is ...:
        descriptions = [{"lang": "en", "value": "Test description"}]
    cve["descriptions"] = descriptions
    return {"vulnerabilities": [{"cve": cve}]}


def decide(payload, variant=VARIANT):
    return analysis.build_report(analysis.extract_record(payload, CVE), CVE, variant)


@pytest.mark.parametrize(
    "score, ui, expected",
    [
        (7.9, "NONE", "other"),
        (8.0, "NONE", "review"),
        (9.8, "NONE", "review"),
        (9.8, "REQUIRED", "other"),
        (8.0, "REQUIRED", "other"),
    ],
)
def test_decision_for_variant_4(score, ui, expected):
    assert decide(make_payload(score=score, ui=ui))["decision"] == expected


def test_sample_gives_review(sample_payload):
    report = decide(sample_payload)
    assert report["decision"] == "review"
    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["rule"] == {
        "threshold": 8.0,
        "field": "userInteraction",
        "expected": "NONE",
    }


def test_not_found_has_null_fields():
    report = decide({"vulnerabilities": []})
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE
    assert report["variant"] == VARIANT
    assert report["rule"]["field"] == "userInteraction"
    for key in ("description", "vuln_status", "cvss_version", "score", "vector"):
        assert report[key] is None


def test_rejected_ignores_high_score():
    report = decide(make_payload(status="Rejected"))
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Test description"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient():
    report = decide(make_payload(status=None))
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None


@pytest.mark.parametrize(
    "metrics", [None, {}, {"cvssMetricV31": []}, {"cvssMetricV2": [{}]}]
)
def test_missing_scores_are_insufficient(metrics):
    payload = make_payload(metrics=metrics if metrics is not None else ...)
    if metrics is None:
        del payload["vulnerabilities"][0]["cve"]["metrics"]
    assert decide(payload)["decision"] == "insufficient_data"


def test_missing_variant_field_is_insufficient():
    payload = make_payload()
    data = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    del data["cvssData"]["userInteraction"]
    report = decide(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("ui", [None, "MAYBE", 1, "none"])
def test_bad_variant_field_raises(ui):
    with pytest.raises(ValueError):
        decide(make_payload(ui=ui))


@pytest.mark.parametrize(
    "score", ["9.8", True, False, None, math.nan, math.inf, -math.inf, -0.1, 10.1]
)
def test_bad_score_raises(score):
    with pytest.raises(ValueError):
        analysis.extract_record(make_payload(score=score), CVE)


@pytest.mark.parametrize("score", [0, 0.0, 10, 10.0])
def test_score_bounds_are_accepted(score):
    assert analysis.extract_record(make_payload(score=score), CVE) is not None


def test_primary_beats_earlier_secondary():
    payload = make_payload()
    items = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]
    secondary = {
        "source": "other",
        "type": "Secondary",
        "cvssData": {"version": "3.1", "baseScore": 1.0, "userInteraction": "REQUIRED"},
    }
    items.insert(0, secondary)
    report = decide(payload)
    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "review"


def test_first_item_used_without_primary():
    payload = make_payload()
    items = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]
    items[0]["type"] = "Secondary"
    items.append(
        {
            "type": "Secondary",
            "cvssData": {"baseScore": 1.0, "userInteraction": "REQUIRED"},
        }
    )
    assert decide(payload)["score"] == 9.8


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}, {}]},
        {"vulnerabilities": [{"cve": None}]},
        {"vulnerabilities": [{"cve": {"id": "CVE-2000-0001"}}]},
    ],
)
def test_bad_structure_raises(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda c: c.update(vulnStatus=""),
        lambda c: c.update(vulnStatus=None),
        lambda c: c.update(descriptions="text"),
        lambda c: c.update(descriptions=[{"lang": "en"}]),
        lambda c: c.update(metrics=None),
        lambda c: c["metrics"].update(cvssMetricV31=None),
        lambda c: c["metrics"].update(cvssMetricV31=["x"]),
        lambda c: c["metrics"]["cvssMetricV31"][0].update(cvssData=None),
        lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].update(version="3.0"),
        lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].update(vectorString=""),
    ],
)
def test_invalid_present_fields_raise(mutation):
    payload = make_payload()
    mutation(payload["vulnerabilities"][0]["cve"])
    with pytest.raises(ValueError):
        analysis.extract_record(payload, CVE)


def test_description_picks_first_non_empty_english():
    descriptions = [
        {"lang": "es", "value": "hola"},
        {"lang": "en", "value": "  "},
        {"lang": "en", "value": "first"},
        {"lang": "en", "value": "second"},
    ]
    record = analysis.extract_record(make_payload(descriptions=descriptions), CVE)
    assert record["description"] == "first"


def test_functions_do_not_mutate_payload(sample_payload):
    before = copy.deepcopy(sample_payload)
    decide(sample_payload)
    assert sample_payload == before


@pytest.mark.parametrize("variant", [0, 16, -1, True, "4", 4.0, None])
def test_bad_variant_raises(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, CVE, variant)


@pytest.mark.parametrize(
    "variant, expected",
    [
        (1, {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"}),
        (8, {"threshold": 9.0, "field": "scope", "expected": "CHANGED"}),
        (15, {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"}),
    ],
)
def test_rule_table(variant, expected):
    assert analysis.build_report(None, CVE, variant)["rule"] == expected
