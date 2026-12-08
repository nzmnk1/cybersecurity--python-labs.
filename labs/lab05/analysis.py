"""Очищення, зведення та обчислення. Тут немає читання й запису файлів."""

import math
import re
from datetime import date

import numpy as np
import pandas as pd
from scipy import stats

GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y_MARKS = ("", "—")
NUMBER_RE = re.compile(r"[+-]?(\d+([.,]\d*)?|[.,]\d+)")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
MIN_PAIRS = 3


class CalculationError(ValueError):
    """Обчислення дало NaN або нескінченність."""


def _parse_number(text):
    """Число з тексту або None, якщо текст не є числом."""
    text = text.strip()
    if not NUMBER_RE.fullmatch(text):
        return None
    value = float(text.replace(",", "."))
    return value if math.isfinite(value) else None

def _is_real_date(text):
    if not DATE_RE.fullmatch(text):
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _row_reason(row):
    """Причина відхилення рядка або None, якщо він придатний."""
    if not row["record_id"].strip():
        return "порожній record_id"
    if not _is_real_date(row["observed_at"]):
        return f"неправильна дата: {row['observed_at']!r}"
    if row["group"] not in GROUPS:
        return f"невідома група: {row['group']!r}"

    x_value = _parse_number(row["x"])
    if x_value is None:
        return f"x не є числом: {row['x']!r}"
    if x_value < 0:
        return f"від'ємне x: {row['x']!r}"

    y_text = row["y"].strip()
    if y_text not in MISSING_Y_MARKS:
        y_value = _parse_number(y_text)
        if y_value is None:
            return f"y не є числом: {row['y']!r}"
        if y_value < 0:
            return f"від'ємне y: {row['y']!r}"
    return None


def clean_data(raw):
    """Очищення за розділом 3.3. Повертає (clean, rejected, quality)."""
    raw = raw.copy()
    raw["record_id"] = raw["record_id"].str.strip()
    reasons = raw.apply(_row_reason, axis=1)
    if len(raw) == 0:
        reasons = pd.Series([], dtype="object")

    is_bad = reasons.notna()
    rejected = raw[is_bad].copy()
    rejected["reason"] = reasons[is_bad]
    valid = raw[~is_bad].copy()

    deduplicated = valid.drop_duplicates(subset="record_id", keep="first").copy()
    duplicate_count = len(valid) - len(deduplicated)

    clean = deduplicated.copy()
    clean["observed_at"] = pd.to_datetime(clean["observed_at"], format="%Y-%m-%d")
    clean["x"] = clean["x"].map(_parse_number).astype("float64")
    clean["y"] = clean["y"].map(
        lambda text: np.nan if text.strip() in MISSING_Y_MARKS else _parse_number(text)
    )
    clean["y"] = clean["y"].astype("float64")
    clean = clean.reset_index(drop=True)
    rejected = rejected.reset_index(drop=True)

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": int(duplicate_count),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    if quality["raw_count"] != (
        quality["rejected_count"] + quality["duplicate_count"] + quality["clean_count"]
    ):
        raise CalculationError("raw_count != rejected + duplicates + clean")
    return clean, rejected, quality


def group_summary(clean, threshold):
    """Зведення за групами (розділ Завдання 3), відсортоване за group."""
    rows = []
    for group, part in clean.groupby("group", sort=True):
        known = part["y"].dropna()
        rows.append(
            {
                "group": group,
                "rows": len(part),
                "known_y": int(part["y"].notna().sum()),
                "missing_y": int(part["y"].isna().sum()),
                "mean_y": float(known.mean()) if len(known) else None,
                "median_y": float(known.median()) if len(known) else None,
                "above_count": int((known >= threshold).sum()),
            }
        )
    columns = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    return pd.DataFrame(rows, columns=columns)


def numpy_summary(clean):
    """Середнє та стандартне відхилення (ddof=0) усіх відомих y."""
    values = clean["y"].dropna().to_numpy(dtype="float64")
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    if not np.all(np.isfinite(values)):
        raise CalculationError("серед y є нескінченні значення")
    mean_y = float(np.mean(values))
    std_y = float(np.std(values, ddof=0))
    if not (math.isfinite(mean_y) and math.isfinite(std_y)):
        raise CalculationError("середнє або стандартне відхилення не скінченні")
    return {"mean_y": mean_y, "std_y": std_y}


def pearson_result(x, y):
    """Кореляція за повними парами: {"pairs", "r", "status"}."""
    x = np.asarray(x, dtype="float64")
    y = np.asarray(y, dtype="float64")
    mask = ~(np.isnan(x) | np.isnan(y))
    x, y = x[mask], y[mask]
    pairs = int(x.size)
    if pairs < MIN_PAIRS:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.all(x == x[0]) or np.all(y == y[0]):
        return {"pairs": pairs, "r": None, "status": "constant_input"}
    r_value = float(stats.pearsonr(x, y).statistic)
    if not math.isfinite(r_value):
        raise CalculationError("pearsonr повернув невизначений коефіцієнт")
    return {"pairs": pairs, "r": r_value, "status": "ok"}


def correlations(clean):
    """Кореляція для всього набору та окремо для кожної групи."""
    by_group = {}
    for group, part in clean.groupby("group", sort=True):
        by_group[group] = pearson_result(part["x"], part["y"])
    return {
        "overall": pearson_result(clean["x"], clean["y"]),
        "by_group": by_group,
    }


def build_summary(clean, quality, variant, threshold):
    """Структура summary.json (розділ 6.2)."""
    return {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary(clean),
        "correlation": correlations(clean),
    }
