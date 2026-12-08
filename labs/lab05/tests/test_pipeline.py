import json

import numpy as np
import pandas as pd
import pytest

from labs.lab05.analysis import (
    build_summary,
    clean_data,
    group_summary,
    numpy_summary,
    pearson_result,
)
from labs.lab05.main import main
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page


def card(record_id, group="group-1", x="1", y="10", date="2026-10-19"):
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f'<h2>Obs <span>1</span></h2><time datetime="{date}">Date</time>'
        f'<span class="group"> {group} </span><span class="x"> {x} </span>'
        f'<span class="y"> {y} </span></article>'
    )


def page(*cards, outside=""):
    body = "".join(cards)
    return (
        f'<html><body><aside><span class="y">999999</span></aside>{outside}'
        f'<main id="measurements">{body}</main></body></html>'
    )


def raw_frame(records):
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def test_parse_page_takes_card_and_skips_outside_element():
    outside = '<article class="measurement"></article>'
    html = page(card("A-1", x="12,5"), outside=outside)
    records = parse_page(html, "page_1.html")
    assert len(records) == 1
    assert records[0]["record_id"] == "A-1"
    assert records[0]["x"] == "12,5"
    assert records[0]["card_index"] == 1
    assert records[0]["source_file"] == "page_1.html"


def test_parse_page_without_container_raises():
    with pytest.raises(PageStructureError):
        parse_page("<html><body></body></html>", "page_1.html")


def test_cleaning_decimal_comma_missing_and_bad_y():
    records = parse_page(
        page(
            card("A-1", y="12,5"),
            card("A-2", y="—"),
            card("A-3", y=""),
            card("A-4", y="abc"),
        ),
        "page_1.html",
    )
    clean, rejected, quality = clean_data(raw_frame(records))
    assert list(clean["record_id"]) == ["A-1", "A-2", "A-3"]
    assert clean["y"].iloc[0] == pytest.approx(12.5)
    assert clean["y"].isna().tolist() == [False, True, True]
    assert list(rejected["record_id"]) == ["A-4"]
    assert rejected["reason"].iloc[0] != ""
    assert quality["missing_y_count"] == 2


def test_cleaning_rejects_bad_required_fields():
    records = parse_page(
        page(
            card(""),
            card("B-2", date="2026-02-30"),
            card("B-3", group="group-9"),
            card("B-4", x="-1"),
            card("B-5", x="nan"),
            card("B-6", y="-5"),
            card("B-7", x="0"),
        ),
        "page_1.html",
    )
    clean, _rejected, quality = clean_data(raw_frame(records))
    assert list(clean["record_id"]) == ["B-7"]
    assert quality["rejected_count"] == 6
    assert clean["x"].iloc[0] == 0


def test_duplicate_id_keeps_first_and_counts_separately():
    first = parse_page(page(card("D-1", y="10"), card("D-2")), "page_1.html")
    second = parse_page(page(card("D-1", y="99"), card("D-3")), "page_2.html")
    clean, _rejected, quality = clean_data(raw_frame(first + second))
    assert list(clean["record_id"]) == ["D-1", "D-2", "D-3"]
    assert clean["y"].iloc[0] == 10
    assert clean["source_file"].iloc[0] == "page_1.html"
    assert quality["duplicate_count"] == 1
    assert quality["raw_count"] == 4
    assert quality["raw_count"] == (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    )


def test_control_example_section_6_2():
    html = page(
        card("C-1", x="1", y="10"),
        card("C-2", x="2", y="—"),
        card("C-3", x="3", y="30"),
    )
    clean, _, quality = clean_data(raw_frame(parse_page(html, "page_1.html")))
    groups = group_summary(clean, 30)
    row = groups.iloc[0]
    assert (row["rows"], row["known_y"], row["missing_y"]) == (3, 2, 1)
    assert row["mean_y"] == pytest.approx(20)
    assert row["median_y"] == pytest.approx(20)
    assert row["above_count"] == 1
    assert numpy_summary(clean)["std_y"] == pytest.approx(10)
    summary = build_summary(clean, quality, 1, 30)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }
    assert summary["correlation"]["by_group"]["group-1"]["pairs"] == 2


def test_threshold_is_inclusive_and_missing_is_not_zero():
    html = page(card("T-1", y="30"), card("T-2", y="29,99"), card("T-3", y="—"))
    clean, _, _ = clean_data(raw_frame(parse_page(html, "page_1.html")))
    row = group_summary(clean, 30).iloc[0]
    assert row["above_count"] == 1
    assert row["mean_y"] == pytest.approx((30 + 29.99) / 2)


def test_pearson_negative_one_and_statuses():
    result = pearson_result([1, 2, 3], [3, 2, 1])
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1)
    assert pearson_result([1, 1, 1], [1, 2, 3])["status"] == "constant_input"
    assert pearson_result([1, 2, 3], [5, 5, 5])["r"] is None
    assert pearson_result([1, 2], [1, 2])["status"] == "insufficient_data"


def test_pearson_uses_complete_pairs_only():
    result = pearson_result([1, 2, 3, 4], [2, np.nan, 6, 8])
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(1)


def write_site(directory, first, second):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "page_1.html").write_text(first, encoding="utf-8")
    (directory / "page_2.html").write_text(second, encoding="utf-8")


def test_main_success_and_refuses_non_empty_output(tmp_path):
    cards1 = [card(f"M-{i}", x=str(i), y=str(i * 100)) for i in range(1, 5)]
    cards2 = [card(f"M-{i}", x=str(i), y=str(i * 100)) for i in range(5, 9)]
    write_site(tmp_path / "in", page(*cards1), page(*cards2))
    out = tmp_path / "out" / "run"
    argv = ["--input-dir", str(tmp_path / "in"), "--output-dir", str(out)]
    assert main(argv) == 0
    for name in ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json"):
        assert (out / name).exists()
    data = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert data["variant"] == 4
    assert data["threshold"] == 5000
    assert data["quality"]["clean_count"] == 8
    before = (out / "clean.csv").read_text(encoding="utf-8")
    assert main(argv) == 1
    assert (out / "clean.csv").read_text(encoding="utf-8") == before


def test_main_errors_give_non_zero_code(tmp_path):
    out = str(tmp_path / "out")
    assert main(["--input-dir", str(tmp_path / "missing"), "--output-dir", out]) == 1
    write_site(tmp_path / "bad", "<html></html>", page(card("Z-1")))
    assert main(["--input-dir", str(tmp_path / "bad"), "--output-dir", out]) == 1
    write_site(tmp_path / "none", page(card("")), page(card("Z-2", group="x")))
    assert main(["--input-dir", str(tmp_path / "none"), "--output-dir", out]) == 1
    assert not (tmp_path / "out").exists()
    (tmp_path / "enc").mkdir()
    (tmp_path / "enc" / "page_1.html").write_bytes(b"\xff\xfe\x00bad")
    (tmp_path / "enc" / "page_2.html").write_text(page(card("Z-3")), encoding="utf-8")
    assert main(["--input-dir", str(tmp_path / "enc"), "--output-dir", out]) == 1


def test_all_y_missing_is_not_an_error(tmp_path):
    cards = [card(f"N-{i}", x=str(i), y="—") for i in range(1, 4)]
    write_site(tmp_path / "in", page(*cards), page(card("N-9", y="")))
    out = tmp_path / "out"
    assert main(["--input-dir", str(tmp_path / "in"), "--output-dir", str(out)]) == 0
    data = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert data["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert data["correlation"]["overall"]["status"] == "insufficient_data"
