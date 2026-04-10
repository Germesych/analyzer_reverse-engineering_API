import os


def build_auth_config() -> dict | None:
    """
    Читает настройки авторизации из .env.

    Переменные окружения:
        USE_AUTH            — "true" чтобы включить авторизацию (default: false)
        AUTH_URL            — страница входа (например: https://example.com/login)
        AUTH_LOGIN          — логин / email
        AUTH_PASSWORD       — пароль
        AUTH_SELECTOR_LOGIN — CSS-селектор поля логина  (например: input[name="email"])
        AUTH_SELECTOR_PASS  — CSS-селектор поля пароля  (например: input[name="password"])
        AUTH_SELECTOR_SUBMIT— CSS-селектор кнопки входа (например: button[type="submit"])

    Возвращает:
        dict — конфиг авторизации для использования в ApiSniffer.do_auth()
        None — если USE_AUTH != "true" (авторизация отключена)

    Пример возвращаемого словаря:
        {
            "url":              "https://example.com/login",
            "login":            "user@example.com",
            "password":         "secret",
            "selector_login":   "input[name='email']",
            "selector_pass":    "input[name='password']",
            "selector_submit":  "button[type='submit']"
        }

    Raises:
        ValueError — если USE_AUTH=true, но какое-либо обязательное поле не заполнено
    """
    if os.getenv("USE_AUTH", "false").lower() != "true":
        return None

    required = {
        "AUTH_URL":             os.getenv("AUTH_URL",             "").strip(),
        "AUTH_LOGIN":           os.getenv("AUTH_LOGIN",           "").strip(),
        "AUTH_PASSWORD":        os.getenv("AUTH_PASSWORD",        "").strip(),
        "AUTH_SELECTOR_LOGIN":  os.getenv("AUTH_SELECTOR_LOGIN",  "").strip(),
        "AUTH_SELECTOR_PASS":   os.getenv("AUTH_SELECTOR_PASS",   "").strip(),
        "AUTH_SELECTOR_SUBMIT": os.getenv("AUTH_SELECTOR_SUBMIT", "").strip(),
    }

    missing = [k for k, v in required.items() if not v]
    if missing:
        raise ValueError(
            f"USE_AUTH=true, но не заданы обязательные поля: {', '.join(missing)}"
        )

    return {
        "url":             required["AUTH_URL"],
        "login":           required["AUTH_LOGIN"],
        "password":        required["AUTH_PASSWORD"],
        "selector_login":  required["AUTH_SELECTOR_LOGIN"],
        "selector_pass":   required["AUTH_SELECTOR_PASS"],
        "selector_submit": required["AUTH_SELECTOR_SUBMIT"],
    }