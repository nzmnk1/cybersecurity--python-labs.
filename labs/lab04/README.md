# ЛР №4. NVD API та автоматизоване тестування

Консольна утиліта: шукає запис CVE в NVD (або читає локальний JSON), застосовує
правило варіанта та друкує JSON-звіт.

## Встановлення
```
pip install requests pytest ruff
```

## Варіант і правило
`shared.student.VARIANT_NUMBER` (варіант 4):
`score >= 8.0` і `cvssData.userInteraction == "NONE"` у тій самій вибраній оцінці CVSS v3.1.

## Запуск
Локально (без мережі):
```
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```
```
```
Коди завершення: 0 - звіт сформовано, 1 - помилка отримання/читання/перевірки даних,
2 - неправильні аргументи або номер варіанта.

## Формат звіту
Ключі: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`,
`score_source`, `vector`, `rule`, `observed`, `decision`
(`not_found`, `rejected`, `insufficient_data`, `review`, `other`).

## Перевірка
```
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
