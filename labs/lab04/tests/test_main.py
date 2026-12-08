import json

import pytest

from labs.lab04 import api_client, main
from labs.lab04.tests.conftest import SAMPLE_PATH

CVE = "CVE-2099-10001"


def forbid_network(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("мережа не мала використовуватися")

    monkeypatch.setattr(main.api_client, "fetch_response", boom)


def test_local_run_prints_report(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 4)
    forbid_network(monkeypatch)
    code = main.main(["--cve", CVE, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert code == 0
    assert report["decision"] == "review"
    assert report["variant"] == 4
    assert captured.err == ""


def test_other_variant_gives_other(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 8)
    assert main.main(["--cve", CVE, "--input", str(SAMPLE_PATH)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "other"


def test_network_mode_uses_fetch(monkeypatch, capsys, sample_payload):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 4)
    monkeypatch.setattr(main.api_client, "fetch_response", lambda cve: sample_payload)
    assert main.main(["--cve", CVE]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_not_found_returns_zero(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 4)
    monkeypatch.setattr(
        main.api_client, "fetch_response", lambda cve: {"vulnerabilities": []}
    )
    assert main.main(["--cve", CVE]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_fetch_error_returns_one(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 4)

    def fail(cve):
        raise api_client.FetchError("NVD повернув HTTP-помилку: 500")

    monkeypatch.setattr(main.api_client, "fetch_response", fail)
    assert main.main(["--cve", CVE]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "500" in captured.err
    assert "Traceback" not in captured.err


def test_invalid_json_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 4)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(bad)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("Помилка")


def test_missing_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 4)
    assert main.main(["--cve", CVE, "--input", str(tmp_path / "no.json")]) == 1
    assert capsys.readouterr().err.startswith("Помилка")


def test_data_error_returns_one(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 4)
    path = tmp_path / "x.json"
    path.write_text('{"vulnerabilities": 5}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert "некоректні дані" in capsys.readouterr().err


@pytest.mark.parametrize("cve", ["cve-2099-10001", "CVE-2099-123", "CVE-99-10001", "x"])
def test_invalid_cve_exits_two(cve):
    with pytest.raises(SystemExit) as exc:
        main.main(["--cve", cve])
    assert exc.value.code == 2


def test_missing_cve_exits_two():
    with pytest.raises(SystemExit) as exc:
        main.main([])
    assert exc.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "4", None])
def test_invalid_variant_returns_two(monkeypatch, capsys, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    assert main.main(["--cve", CVE, "--input", str(SAMPLE_PATH)]) == 2
    assert capsys.readouterr().out == ""
