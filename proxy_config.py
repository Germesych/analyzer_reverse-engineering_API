import os


def build_proxy_config() -> dict | None:
    """
    Читает настройки прокси из .env и собирает конфиг для Playwright.

    Переменные окружения:
        USE_PROXY   — "true" чтобы включить прокси (default: false)
        PROXY_IP    — IP-адрес прокси сервера (например: 192.168.1.1)
        PROXY_PORT  — порт прокси (например: 8080)
        PROXY_USER  — логин (опционально, только если прокси требует авторизацию)
        PROXY_PASS  — пароль (опционально)

    Возвращает:
        dict — конфиг для передачи в browser.new_context(proxy=...)
        None — если USE_PROXY != "true" (прокси отключён)

    Пример возвращаемого словаря:
        {
            "server":   "http://192.168.1.1:8080",
            "username": "admin",   # только если заданы PROXY_USER и PROXY_PASS
            "password": "secret"
        }

    Raises:
        ValueError — если USE_PROXY=true, но PROXY_IP или PROXY_PORT не заданы
    """
    if os.getenv("USE_PROXY", "false").lower() != "true":
        return None

    ip   = os.getenv("PROXY_IP",   "").strip()
    port = os.getenv("PROXY_PORT", "").strip()

    if not ip or not port:
        raise ValueError(
            "USE_PROXY=true, но PROXY_IP или PROXY_PORT не заданы в .env"
        )

    config: dict = {"server": f"http://{ip}:{port}"}

    user     = os.getenv("PROXY_USER", "").strip()
    password = os.getenv("PROXY_PASS", "").strip()

    if user and password:
        config["username"] = user
        config["password"] = password

    return config