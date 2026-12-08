"""HTML -> первинні записи. Тут немає читання файлів і аналізу чисел."""

from bs4 import BeautifulSoup

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
CARD_SELECTOR = "main#measurements article.measurement"


class PageStructureError(ValueError):
    """Сторінка не містить очікуваного контейнера або карток."""


def _field_text(card, selector):
    """Текст поля в межах картки; порожній рядок, якщо елемента немає."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def parse_page(html, source_file):
    """Повертає список первинних записів (словників) з однієї сторінки."""
    soup = BeautifulSoup(html, "html.parser")
    if soup.select_one("main#measurements") is None:
        raise PageStructureError(f"{source_file}: немає контейнера main#measurements")
    cards = soup.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(f"{source_file}: у контейнері немає карток")

    records = []
    for index, card in enumerate(cards, start=1):
        time_element = card.select_one("time")
        observed_at = ""
        if time_element is not None:
            observed_at = (time_element.get("datetime") or "").strip()
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": (card.get("data-id") or "").strip(),
                "observed_at": observed_at,
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )
    return records
