import asyncio
import json
import logging
import os
from collections import defaultdict
from dotenv import load_dotenv
from playwright.async_api import async_playwright, Response
from playwright_stealth import Stealth

from proxy_config import build_proxy_config
from auth_config import build_auth_config
from protection_detector import detect_protections

load_dotenv()


# =========================
# LOGGER
# =========================
def setup_logger() -> logging.Logger:
    """
    Настраивает логгер с двумя обработчиками:
    - StreamHandler  → выводит INFO и выше в консоль
    - FileHandler    → пишет WARNING и выше в errors.log

    errors.log перезаписывается при каждом запуске (mode="w").
    """
    logger = logging.getLogger("ApiSniffer")
    logger.setLevel(logging.DEBUG)

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")

    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    console.setFormatter(fmt)

    file_handler = logging.FileHandler("errors.log", mode="w", encoding="utf-8")
    file_handler.setLevel(logging.WARNING)
    file_handler.setFormatter(fmt)

    logger.addHandler(console)
    logger.addHandler(file_handler)

    return logger


log = setup_logger()


# =========================
# MAIN CLASS
# =========================
class ApiSniffer:
    """
    Перехватывает XHR/fetch запросы на целевом сайте через Playwright,
    анализирует найденные API-эндпоинты и сохраняет:

    - analyzer_captured_raw.jsonl  — все перехваченные запросы построчно
    - analyzer_api_report.json     — отчёт с оценкой каждого эндпоинта
    - analyzer_top_bodies.json     — полный JSON-ответ топ-3 эндпоинтов
    - analyzer_cookies.json        — все куки браузера после загрузки страницы
    - analyzer_protections.json    — сводка обнаруженных защит сайта
    - errors.log                   — ошибки, возникшие во время работы

    Переменные окружения (.env):
        TARGET_URL        — адрес сайта для анализа
        AUTO_SCROLL       — "true" чтобы включить автоскролл до конца страницы
        LOAD_COOKIES_FILE — путь к JSON с куками для загрузки при старте

    Прокси настраивается в proxy_config.py / .env (USE_PROXY, PROXY_*).
    Авторизация настраивается в auth_config.py / .env (USE_AUTH, AUTH_*).
    """

    def __init__(self, target_url: str):
        self.target_url = target_url

        script_dir = os.path.dirname(os.path.abspath(__file__))
        data_dir = os.path.join(script_dir, "data")

        # Убедиться, что папка data существует
        os.makedirs(data_dir, exist_ok=True)

        self.raw_file = os.path.join(data_dir, "analyzer_captured_raw.jsonl")
        self.report_file = os.path.join(data_dir, "analyzer_api_report.json")
        self.cookies_file = os.path.join(data_dir, "analyzer_cookies.json")
        self.full_bodies_file = os.path.join(data_dir, "analyzer_top_bodies.json")
        self.protections_file = os.path.join(data_dir, "analyzer_protections.json")

        self.should_scroll     = os.getenv("AUTO_SCROLL", "false").lower() == "true"
        self.load_cookies_file = os.getenv("LOAD_COOKIES_FILE", "").strip()

        # конфиги из отдельных модулей
        self.proxy = build_proxy_config()
        self.auth  = build_auth_config()

        # словарь url → список перехваченных записей
        self.api_map = defaultdict(list)

        # сводка защит: название → список url где обнаружена
        self.detected_protections: dict[str, list[str]] = defaultdict(list)

        self.context = None

        open(self.raw_file, "w").close()

        log.info(f"Инициализация. Цель: {target_url}")
        log.info(f"Прокси:       {'включён → ' + self.proxy['server'] if self.proxy else 'отключён'}")
        log.info(f"Авторизация:  {'включена' if self.auth else 'отключена'}")
        log.info(f"Куки при старте: {self.load_cookies_file or 'не загружаются'}")

    # =========================
    # HEADER FILTER
    # =========================
    def extract_interesting_headers(self, headers: dict) -> dict:
        """
        Оставляет только заголовки полезные для авторизации:
        токены, ключи, куки, x-заголовки.
        """
        result = {}
        for k, v in headers.items():
            key = k.lower()
            if any([
                "auth" in key,
                "token" in key,
                "key" in key,
                "cookie" in key,
                key.startswith("x-")
            ]):
                result[k] = v
        return result

    # =========================
    # RESPONSE HANDLER
    # =========================
    async def handle_response(self, response: Response):
        """
        Срабатывает на каждый сетевой ответ от Playwright.

        Пропускает не-XHR/fetch, аналитику и не-JSON ответы.

        Для подходящих запросов:
        - парсит JSON-ответ и post_data
        - определяет форму данных и размер
        - запускает detect_protections() на заголовках ответа
        - пишет в raw-файл, добавляет в api_map
        - логирует эндпоинт в консоль
        """
        try:
            req = response.request

            if req.resource_type not in ["fetch", "xhr"]:
                return

            url = response.url

            if any(x in url.lower() for x in ["analytics", "facebook", "sentry", "hotjar"]):
                return

            content_type = response.headers.get("content-type", "")
            if "json" not in content_type:
                return

            try:
                data = await response.json()
            except Exception as e:
                log.warning(f"Не удалось распарсить JSON от {url}: {e}")
                data = None

            # тело запроса (POST/PUT payload)
            post_data = None
            try:
                raw_post = req.post_data
                if raw_post:
                    try:
                        post_data = json.loads(raw_post)
                    except:
                        post_data = raw_post
            except Exception as e:
                log.warning(f"Не удалось прочитать post_data для {url}: {e}")

            # форма и размер данных
            size = 1
            shape = "object"
            if isinstance(data, list):
                shape, size = "list", len(data)
            elif isinstance(data, dict):
                for v in data.values():
                    if isinstance(v, list):
                        shape, size = "list", len(v)
                        break

            body_preview = str(data)[:500] if data else None

            # проверяем защиты сайта
            protections = detect_protections(
                headers=dict(response.headers),
                status=response.status,
                body_preview=body_preview,
                url=url
            )
            for p in protections:
                self.detected_protections[p].append(url)
                log.warning(f"Защита обнаружена: {p} на {url}")

            entry = {
                "url": url,
                "method": req.method,
                "status": response.status,
                "request_headers": self.extract_interesting_headers(req.headers),
                "response_headers": self.extract_interesting_headers(response.headers),
                "post_data": post_data,
                "shape": shape,
                "size": size,
                "preview": body_preview,
                "_full_data": data
            }

            log.info(f"[{req.method}] {url}  shape={shape} size={size}")

            raw_entry = {k: v for k, v in entry.items() if k != "_full_data"}
            with open(self.raw_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(raw_entry, ensure_ascii=False) + "\n")

            self.api_map[url].append(entry)

        except Exception as e:
            log.error(f"handle_response упал неожиданно: {e}", exc_info=True)

    # =========================
    # SCORE ENGINE
    # =========================
    def score_api(self, url: str, entries: list) -> int:
        """
        Оценивает важность API-эндпоинта по эвристикам (0–100+):

        +2  за каждый вызов (макс. 20)
        +до 20 за размер ответа
        +20 если ответ — список
        +10 если есть auth-заголовки
        +10 если есть post_data
        +20 если url содержит api/list/feed/job/post
        +10 если url содержит page/offset/cursor
        """
        score = 0

        freq = len(entries)
        score += min(freq * 2, 20)

        avg_size = sum(e["size"] for e in entries) / freq
        score += min(avg_size, 20)

        if any(e["shape"] == "list" for e in entries):
            score += 20

        if any(e["request_headers"] for e in entries):
            score += 10

        if any(e.get("post_data") for e in entries):
            score += 10

        if any(x in url.lower() for x in ["api", "list", "feed", "job", "post"]):
            score += 20

        if any(x in url.lower() for x in ["page", "offset", "cursor"]):
            score += 10

        return int(score)

    # =========================
    # BUILD REPORT
    # =========================
    def build_report(self):
        """
        Строит итоговый отчёт по всем перехваченным эндпоинтам.

        Сохраняет:
        - analyzer_api_report.json   — отсортированный по score
        - analyzer_top_bodies.json   — полный body топ-3 эндпоинтов
        - analyzer_protections.json  — сводка всех обнаруженных защит
        """
        report = []

        for url, entries in self.api_map.items():
            score = self.score_api(url, entries)
            pagination = any(x in url.lower() for x in ["page", "offset", "cursor"])

            report.append({
                "url": url,
                "score": score,
                "is_main_api": score > 50,
                "methods": list(set(e["method"] for e in entries)),
                "data_shape": list(set(e["shape"] for e in entries)),
                "avg_items": int(sum(e["size"] for e in entries) / len(entries)),
                "pagination_detected": pagination,
                "headers": entries[0]["request_headers"],
                "post_data_sample": entries[0].get("post_data"),
                "preview": entries[0]["preview"]
            })

        report.sort(key=lambda x: x["score"], reverse=True)

        with open(self.report_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        log.info(f"Отчёт сохранён: {self.report_file} ({len(report)} эндпоинтов)")

        # топ-3 полных ответа
        top_bodies = []
        for item in report[:3]:
            entries = self.api_map.get(item["url"], [])
            if entries:
                top_bodies.append({
                    "url": item["url"],
                    "score": item["score"],
                    "full_body": entries[0].get("_full_data")
                })

        with open(self.full_bodies_file, "w", encoding="utf-8") as f:
            json.dump(top_bodies, f, indent=2, ensure_ascii=False)
        log.info(f"Топ-3 body сохранены: {self.full_bodies_file}")

        # сводка защит в отдельный файл
        protections_report = {
            name: {"count": len(urls), "urls": urls}
            for name, urls in self.detected_protections.items()
        }
        with open(self.protections_file, "w", encoding="utf-8") as f:
            json.dump(protections_report, f, indent=2, ensure_ascii=False)

        if protections_report:
            log.warning(f"Обнаружены защиты: {list(protections_report.keys())} → {self.protections_file}")
        else:
            log.info("Защит не обнаружено")

    # =========================
    # SCROLL
    # =========================
    async def smart_scroll(self, page):
        """
        Скролит страницу вниз пока она растёт.

        Останавливается когда высота страницы не изменилась два раза подряд —
        признак того что контент закончился (конец infinite scroll).
        """
        log.info("Скролл до конца страницы...")
        no_growth_count = 0

        while True:
            prev_height = await page.evaluate("document.body.scrollHeight")

            await page.mouse.wheel(0, 3000)
            await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            await asyncio.sleep(1.5)

            new_height = await page.evaluate("document.body.scrollHeight")

            if new_height == prev_height:
                no_growth_count += 1
                log.info(f"Страница не выросла ({no_growth_count}/2)")
                if no_growth_count >= 2:
                    log.info("Достигнут конец страницы")
                    break
            else:
                no_growth_count = 0
                log.info(f"Высота: {prev_height} → {new_height}")

    # =========================
    # AUTH
    # =========================
    async def do_auth(self, page):
        """
        Выполняет авторизацию на сайте если USE_AUTH=true.

        Заходит на AUTH_URL, вводит логин и пароль в поля AUTH_SELECTOR_LOGIN
        и AUTH_SELECTOR_PASS, нажимает AUTH_SELECTOR_SUBMIT.
        После нажатия ждёт загрузки страницы (3 сек).

        Все селекторы и URL задаются в .env. Если авторизация отключена
        или auth=None — метод ничего не делает.
        """
        if not self.auth:
            return

        log.info(f"Авторизация на {self.auth['url']}...")

        await page.goto(self.auth["url"], wait_until="domcontentloaded")
        await asyncio.sleep(2)

        await page.fill(self.auth["selector_login"], self.auth["login"])
        await page.fill(self.auth["selector_pass"],  self.auth["password"])
        await page.click(self.auth["selector_submit"])

        await asyncio.sleep(3)
        log.info("Авторизация выполнена")

    # =========================
    # RUN
    # =========================
    async def run(self):
        """
        Главный метод запуска.

        Последовательность:
        1. Запускает Playwright + Stealth
        2. Применяет прокси если USE_PROXY=true
        3. Загружает куки из LOAD_COOKIES_FILE если задан
        4. Выполняет авторизацию если USE_AUTH=true
        5. Переходит на TARGET_URL и слушает ответы
        6. Скролит до конца если AUTO_SCROLL=true
        7. Сохраняет куки текущей сессии
        8. Строит отчёт, сохраняет сводку защит
        9. Закрывает браузер
        """
        stealth = Stealth()

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=False)

            self.context = await browser.new_context(
                ignore_https_errors=True,
                proxy=self.proxy
            )

            await stealth.apply_stealth_async(self.context)

            # загружаем куки от предыдущей сессии
            if self.load_cookies_file and os.path.exists(self.load_cookies_file):
                with open(self.load_cookies_file, encoding="utf-8") as f:
                    cookies = json.load(f)
                await self.context.add_cookies(cookies)
                log.info(f"Куки загружены из {self.load_cookies_file} ({len(cookies)} шт.)")
            elif self.load_cookies_file:
                log.warning(f"Файл куки не найден: {self.load_cookies_file}")

            page = await self.context.new_page()
            page.on("response", self.handle_response)

            # авторизация (если включена)
            await self.do_auth(page)

            log.info(f"Открываем: {self.target_url}")
            await page.goto(self.target_url, wait_until="domcontentloaded")
            await asyncio.sleep(3)

            if self.should_scroll:
                await self.smart_scroll(page)

            await asyncio.sleep(3)

            # сохраняем куки текущей сессии
            cookies = await self.context.cookies()
            with open(self.cookies_file, "w", encoding="utf-8") as f:
                json.dump(cookies, f, indent=2, ensure_ascii=False)
            log.info(f"Куки сохранены: {self.cookies_file} ({len(cookies)} шт.)")

            self.build_report()

            log.info("Готово. Закрываем браузер.")
            await browser.close()


# =========================
# ENTRY POINT
# =========================
if __name__ == "__main__":
    target = os.getenv(
        "TARGET_URL",
        "https://justjoin.it/job-offers/all-locations/python"
    )

    sniffer = ApiSniffer(target)
    asyncio.run(sniffer.run())