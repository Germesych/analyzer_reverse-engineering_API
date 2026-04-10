# =========================
# СИГНАТУРЫ ЗАЩИТ
# =========================
# Словарь: название защиты → функция-проверка заголовков (dict → bool)
PROTECTION_HEADERS: dict[str, callable] = {
    "Cloudflare":  lambda h: "cf-ray" in h,
    "PerimeterX":  lambda h: any(k.startswith("x-px") for k in h),
    "DataDome":    lambda h: "x-datadome" in h,
    "Akamai":      lambda h: any(k.startswith("x-akamai") for k in h),
    "Imperva":     lambda h: "x-iinfo" in h,
    "Kasada":      lambda h: "x-kpsdk-ct" in h,
}

# Фрагменты URL которые указывают на редирект антибот-системы
PROTECTION_URL_PATTERNS: list[str] = [
    "/cdn-cgi/",        # Cloudflare
    "/_Incapsula_Resource",  # Imperva
    "/px/",             # PerimeterX landing
]

# Слова в теле ответа которые указывают на капчу или блокировку
CAPTCHA_KEYWORDS: list[str] = [
    "captcha",
    "robot",
    "are you human",
    "i am not a robot",
    "access denied",
    "blocked",
    "ddos protection",
]


def detect_protections(
    headers: dict,
    status: int,
    body_preview: str | None,
    url: str = ""
) -> list[str]:
    """
    Анализирует ответ сервера на признаки антибот-защиты.

    Проверяет четыре источника:
    1. Заголовки ответа — сигнатуры известных защит (Cloudflare, PerimeterX и др.)
    2. HTTP статус — 429 (rate limit), 403 (блокировка)
    3. URL — паттерны редиректов антибот-систем
    4. Тело ответа — ключевые слова капчи и блокировки

    Аргументы:
        headers      — заголовки ответа (любой регистр, будут приведены к нижнему)
        status       — HTTP статус ответа
        body_preview — первые N символов тела ответа (или None)
        url          — URL запроса (для проверки паттернов редиректов)

    Возвращает список строк с названиями обнаруженных защит.
    Пустой список — защит не обнаружено.

    Пример возвращаемого значения:
        ["Cloudflare", "RateLimit-429"]
    """
    found: list[str] = []

    # приводим заголовки к нижнему регистру для единообразия
    lower_headers = {k.lower(): v for k, v in headers.items()}

    # 1. проверяем заголовки по сигнатурам
    for name, check in PROTECTION_HEADERS.items():
        if check(lower_headers):
            found.append(name)

    # 2. проверяем статус
    if status == 429:
        found.append("RateLimit-429")

    if status == 403:
        found.append("Blocked-403")

    # 3. проверяем URL на паттерны редиректов
    if url:
        for pattern in PROTECTION_URL_PATTERNS:
            if pattern in url:
                found.append(f"Redirect:{pattern.strip('/')}")
                break  # достаточно одного совпадения

    # 4. проверяем тело ответа на ключевые слова
    if body_preview:
        lower_body = body_preview.lower()
        for keyword in CAPTCHA_KEYWORDS:
            if keyword in lower_body:
                found.append(f"Captcha:{keyword}")
                break  # достаточно первого совпадения

    return found