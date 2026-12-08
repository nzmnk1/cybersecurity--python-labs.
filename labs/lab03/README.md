# Лабораторна робота №3

Web API на FastAPI з базою SQLite. Предметна область (варіант 4): облік подій автентифікації.
Записи містять кількість подій певного типу (поле `value`, ціле число від 0, поріг 20).

Категорії: failed_login, blocked_account, mfa_failure.

## Встановлення

З кореня репозиторію, у віртуальному середовищі:

```
pip install -r requirements.txt
```

## Заповнення бази

```
python -m labs.lab03.seed
```

Команда створює базу (data/lab3.sqlite3) і додає 3 категорії та 8 записів з data/seed.json.
Якщо база вже заповнена, нічого не змінюється. Сам файл бази в git не додається.

## Запуск

```
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

Документація: http://127.0.0.1:8000/docs

## Приклади запитів

```
curl.exe -i "http://127.0.0.1:8000/ping"
curl.exe -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5"
curl.exe -i "http://127.0.0.1:8000/records?min_value=20"
```

Створення запису, відповідь 201:

```
curl -i -X POST "http://127.0.0.1:8000/records" -H "Content-Type: application/json" -d '{"code":"V04-TEST","title":"Тестовий запис","category_id":1,"value":7,"status":"new"}'
```

Пакетне створення з дублікатом code повертає 409, і жоден запис пакета не зберігається:

```
curl -i -X POST "http://127.0.0.1:8000/records/bulk" -H "Content-Type: application/json" -d '[{"code":"V04-ROLLBACK","title":"Перший елемент","category_id":1,"value":4,"status":"new"},{"code":"V04-01","title":"Дублікат коду","category_id":2,"value":5,"status":"new"}]'
`   ``