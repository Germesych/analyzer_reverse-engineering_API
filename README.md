# Analyzer reverse-engineering API

Ниже представлен полный `README.md` файл с инструкцией по развертыванию проекта с использованием `uv`.

```markdown
# Инструкция по развертыванию проекта (uv)

Этот проект использует [uv](https://github.com/astral-sh/uv) — чрезвычайно быстрый менеджер пакетов Python, написанный на Rust. Он заменяет собой `pip`, `virtualenv` и частично `poetry`.

## 1. Установка uv

Если у вас еще не установлен `uv`, установите его одним из способов:

**macOS / Linux:**
```bash
curl -LsSf [https://astral-sh.uv/install.sh](https://astral-sh.uv/install.sh) | sh
```

**Windows (PowerShell):**
```powershell
powershell -c "irel [https://astral-sh.uv/install.ps1](https://astral-sh.uv/install.ps1) | iex"
```

**Через pip (универсальный способ):**
```bash
pip install uv
```

## 2. Подготовка окружения

Перейдите в корневую директорию проекта и выполните создание виртуального окружения:

```bash
# Создает папку .venv и выбирает подходящую версию Python
uv venv
```

## 3. Активация окружения

**macOS / Linux:**
```bash
source .venv/bin/activate
```

**Windows:**
```powershell
.venv\Scripts\activate
```

## 4. Установка зависимостей

`uv` автоматически синхронизирует состояние вашего окружения с файлами конфигурации.

### Если есть `pyproject.toml`:
Просто выполните синхронизацию. `uv` сам создаст lock-файл и установит всё необходимое:
```bash
uv sync
```

### Если есть только `requirements.txt`:
Если проект старый и не переведен на `pyproject.toml`, используйте привычную команду (но через `uv`, что в 10-100 раз быстрее):
```bash
uv pip install -r requirements.txt
```

## 5. Работа с зависимостями (шпаргалка)

- **Добавить новый пакет:** `uv add имя_пакета`
- **Добавить пакет в dev-зависимости:** `uv add --dev имя_пакета`
- **Удалить пакет:** `uv remove имя_пакета`
- **Запустить скрипт внутри окружения (без активации):** `uv run python main.py`

## 6. Обновление интерпретатора

Если проекту нужна конкретная версия Python, которой нет в системе, `uv` может скачать её сам:
```bash
uv python install 3.14
```
