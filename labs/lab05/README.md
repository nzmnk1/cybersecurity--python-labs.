# Лабораторна робота 5 — парсинг HTML та аналіз даних

**Варіант 4.** Освітні курси; одиниця спостереження — курс.
x — тривалість, год; y — вартість, грн; поріг T = 5000 (відбираються записи з y >= 5000).

## Встановлення

З кореня репозиторію, у віртуальному середовищі з Python 3.12+:

```
pip install -r requirements.txt
```

`VARIANT_NUMBER` у `shared/student.py` має дорівнювати 4.

## Запуск

```
python -m labs.lab05.main --input-dir labs/lab05/data/variant_04 --output-dir labs/lab05/results/run_01
```

Каталог результатів має бути новим або порожнім, інакше програма завершиться з помилкою без перезапису.

## Вихідні файли

- `clean.csv` — чисті рядки (дати `YYYY-MM-DD`, порожній y = пропуск);
- `rejected.csv` — відхилені рядки з колонкою `reason`;
- `group_summary.csv` — зведення за групами;
- `summary.json` — якість даних, середнє та std (ddof=0), кореляції Пірсона.

## Перевірки

```
python -m pytest labs/lab05/tests -q
ruff check labs/lab05
ruff format --check labs/lab05
```

## Структура

- `parsing.py` — HTML → первинні записи;
- `analysis.py` — очищення, зведення, NumPy, кореляція;
- `main.py` — аргументи, читання файлів, запис результатів, коди виходу.
