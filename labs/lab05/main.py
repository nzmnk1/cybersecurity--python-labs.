"""Аргументи та послідовність виконання лабораторної роботи 5."""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import (
    CalculationError,
    build_summary,
    clean_data,
    group_summary,
)
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

# Налаштування свого варіанта: освітні курси, y — вартість, грн.
VARIANT_SETTINGS = {4: {"threshold": 5000}}
PAGE_FILES = ("page_1.html", "page_2.html")
OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")


class RunError(Exception):
    """Зрозуміла користувачу причина завершення з ненульовим кодом."""


def build_parser():
    parser = argparse.ArgumentParser(description="Лабораторна робота 5")
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    return parser


def read_pages(input_dir):
    """Читає page_1.html та page_2.html (UTF-8) у визначеному порядку."""
    pages = []
    for name in PAGE_FILES:
        path = input_dir / name
        try:
            pages.append((name, path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            raise RunError(f"Файл не знайдено: {path}") from None
        except UnicodeDecodeError:
            raise RunError(f"Файл не є правильним UTF-8: {path}") from None
        except OSError as error:
            raise RunError(f"Не вдалося прочитати {path}: {error.strerror}") from None
    return pages


def analyze(input_dir, threshold, variant):
    """Читання, розбір, очищення та обчислення без запису файлів."""
    records = []
    for name, html in read_pages(input_dir):
        try:
            records.extend(parse_page(html, name))
        except PageStructureError as error:
            raise RunError(f"Неправильна структура сторінки: {error}") from None
    raw = pd.DataFrame(records, columns=RAW_COLUMNS)

    clean, rejected, quality = clean_data(raw)
    if clean.empty:
        raise RunError("Після очищення не лишилося придатних рядків.")
    try:
        summary = build_summary(clean, quality, variant, threshold)
    except CalculationError as error:
        raise RunError(f"Помилка обчислення: {error}") from None
    return clean, rejected, group_summary(clean, threshold), summary


def write_results(output_dir, clean, rejected, groups, summary):
    """Записує чотири файли у новий або порожній каталог."""
    if output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir())):
        raise RunError(
            f"Каталог результатів не порожній (або це не каталог): {output_dir}. "
            "Оберіть інший каталог; наявні файли не перезаписано."
        )
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        clean.to_csv(
            output_dir / "clean.csv",
            index=False,
            encoding="utf-8",
            date_format="%Y-%m-%d",
        )
        rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        groups.to_csv(output_dir / "group_summary.csv", index=False, encoding="utf-8")
        text = json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)
        (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        raise RunError(
            f"Не вдалося записати результати в {output_dir}: {error}. "
            "Результат неповний."
        ) from None


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        settings = VARIANT_SETTINGS.get(VARIANT_NUMBER)
        if settings is None:
            raise RunError(
                f"Для варіанта {VARIANT_NUMBER} немає налаштувань; "
                "у shared/student.py має бути VARIANT_NUMBER = 4."
            )
        clean, rejected, groups, summary = analyze(
            args.input_dir, settings["threshold"], VARIANT_NUMBER
        )
        write_results(args.output_dir, clean, rejected, groups, summary)
    except RunError as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1
    print(f"Готово: чотири файли збережено в {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
