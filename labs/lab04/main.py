"""Консольна утиліта: запис CVE з NVD і звіт за правилом варіанта."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _cve_arg(value: str) -> str:
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("очікується формат CVE-YYYY-NNNN")
    return value


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def load_response(path: str | Path) -> Any:
    """Читає UTF-8 JSON-файл із локальною відповіддю NVD."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    """Повертає код завершення: 0 - звіт сформовано, 1 - помилка даних, 2 - аргументи."""
    variant = VARIANT_NUMBER
    if isinstance(variant, bool) or not isinstance(variant, int) or not 1 <= variant <= 15:
        _error("номер варіанта має бути цілим числом від 1 до 15")
        return 2

    parser = argparse.ArgumentParser(description="Перегляд запису CVE з NVD")
    parser.add_argument("--cve", required=True, type=_cve_arg)
    parser.add_argument("--input", help="локальний JSON-файл відповіді NVD")
    args = parser.parse_args(argv)

    try:
        if args.input:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except api_client.FetchError as exc:
        _error(str(exc))
        return 1
    except FileNotFoundError:
        _error("файл не знайдено")
        return 1
    except OSError:
        _error("не вдалося прочитати файл")
        return 1
    except json.JSONDecodeError:
        _error("файл не є коректним JSON")
        return 1
    except UnicodeDecodeError:
        _error("файл має бути у кодуванні UTF-8")
        return 1
    except ValueError as exc:
        _error(f"некоректні дані: {exc}")
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
