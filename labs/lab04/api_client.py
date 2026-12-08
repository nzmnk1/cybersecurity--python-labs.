"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)


class FetchError(Exception):
    """Помилка отримання даних; повідомлення безпечне для виведення."""


def build_headers() -> dict[str, str]:
    """Accept і, якщо задано NVD_API_KEY, apiKey (ключ читається під час виклику)."""
    headers = {"Accept": "application/json"}
    key = os.getenv("NVD_API_KEY")
    if key is not None and key.strip():
        headers["apiKey"] = key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Один GET до NVD; повертає декодований JSON або піднімає FetchError."""
    try:
        response = requests.get(
            NVD_URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
        if response.status_code != 200:
            raise FetchError(f"Неочікуваний HTTP-статус: {response.status_code}")
        return response.json()
    except requests.exceptions.Timeout:
        raise FetchError("Перевищено час очікування відповіді NVD") from None
    except requests.exceptions.ConnectionError:
        raise FetchError("Не вдалося з'єднатися з NVD") from None
    except requests.exceptions.HTTPError as exc:
        status = getattr(exc.response, "status_code", "невідомий")
        raise FetchError(f"NVD повернув HTTP-помилку: {status}") from None
    except requests.exceptions.JSONDecodeError:
        raise FetchError("Відповідь NVD не є коректним JSON") from None
    except requests.exceptions.RequestException:
        raise FetchError("Помилка запиту до NVD") from None
