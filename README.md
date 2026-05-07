# NetProbe — Асинхронный сканер для сетевой разведки и DPI-анализа

**v1.0.0** • Python 3.9+ • Linux/macOS/Termux • [MIT License](LICENSE)

Модульный асинхронный инструмент для активной сетевой разведки с поддержкой мультипротокольного анализа, валидации по белым спискам и работы в ограниченном окружении (Termux).

---

## Возможности

| Протокол | Проверка | Вывод в `service_info` |
|----------|----------|----------------------|
| **TCP** | Доступность порта | `{"protocol":"TCP","status":"open\|closed"}` |
| **HTTPS** | TLS handshake + SNI | `{"protocol":"HTTPS","tls_valid":bool}` |
| **SSH** | Banner grabbing | `{"protocol":"SSH","version":"SSH-2.0-..."}` |
| **DNS** | A-записи (RFC 1035) | `{"protocol":"DNS","resolved_ips":[...]}` |
| **HTTP** | Заголовки Server / X-Powered-By | `{"protocol":"HTTP","server":"nginx/..."}` |
| **DPI** | Валидация DNS→CIDR→TLS | `{"status":"whitelisted\|external_or_cloud_ip\|..."}` |

- ⚡ Асинхронность (`asyncio` + `Semaphore`) — масштабирование до сотен целей
- 🔄 Авто-роутинг по порту: `:443`→`HTTPSTarget`, `:22`→`SSHTarget` и т.д.
- 📱 Termux-ready: фоллбэк на синхронный DNS, `--skip-tls` для обхода ограничений
- 🧪 Протестировано: 26 тестов pytest, покрытие критических модулей ≥75%
- 📊 Прогресс-бар (`tqdm`), экспорт в JSON, настраиваемое логирование

---

## Установка

```bash
# Клонирование
git clone https://github.com/yourusername/netprobe.git
cd netprobe

# Виртуальное окружение
python -m venv .venv && source .venv/bin/activate

# Установка
pip install -e .
```

---

## Быстрый старт

```bash
# Одиночная цель
netprobe --ip example.com --https --timeout 3.0

# Пакетное сканирование
netprobe --input targets.txt --output results.json --concurrency 20

# DPI-аудит (Termux-friendly)
netprobe --input list.txt --trusted-ranges trusted.txt \
         --dpi --skip-tls --output dpi.json --timeout 10.0

# Режим отладки
netprobe --ip test.com --port 443 --log-level DEBUG 2>&1 | tee debug.log
```

**Формат файла целей** (`targets.txt`):
```txt
example.com:443
google.com:443
8.8.8.8:53
[2001:db8::1]:443  # IPv6
```

---

## Справка по CLI

| Флаг | Описание | Пример |
|------|----------|--------|
| `--ip` | Одиночная цель (домен или IP) | `--ip example.com` |
| `--port` | TCP-порт (1–65535) | `--port 443` |
| `--https` | Проверка через TLS (подразумевает порт 443) | `--https` |
| `--input` | Файл со списком целей (`host:port`) | `--input targets.txt` |
| `--output` | Экспорт результатов в JSON | `--output results.json` |
| `--dpi` | Включить DPI/whitelist-валидацию | `--dpi` |
| `--trusted-ranges` | Файл с доверенными CIDR-диапазонами (рекомендуется с `--dpi`) | `--trusted-ranges trusted.txt` |
| `--skip-tls` | Пропустить TLS-проверку в режиме DPI (для Termux/мобильных сетей) | `--skip-tls` |
| `--timeout` | Таймаут подключения в секундах | `--timeout 10.0` |
| `--concurrency` | Максимальное число параллельных соединений | `--concurrency 20` |
| `--log-level` | Уровень логирования: DEBUG\|INFO\|WARNING\|ERROR | `--log-level DEBUG` |
| `--no-progress` | Отключить прогресс-бар (для CI/логирования) | `--no-progress` |

> ⚠️ Флаги `--ip` и `--input` взаимоисключающие. `--dpi` работает без `--trusted-ranges`, но проверка CIDR будет пропущена.

---

## Алгоритм DPI-валидации

При включении `--dpi` каждая цель проходит трёхэтапную проверку:

1. **DNS-резолв** → получение списка IP-адресов (async + синхронный фоллбэк для Termux)
2. **CIDR-проверка** → вхождение IP в доверенные диапазоны (модуль `ipaddress`)
3. **TLS-валидация** → проверка сертификата (опционально; пропуск через `--skip-tls`)

**Вердикты** (`service_info.status`):
- `whitelisted` — DNS✓ + CIDR✓ + TLS✓ + совпадение CN/SAN
- `whitelisted_ip_cert_mismatch` — DNS✓ + CIDR✓ + TLS✓ + несовпадение CN/SAN
- `whitelisted_dns_cidr_only` — DNS✓ + CIDR✓ + TLS пропущен (`--skip-tls`)
- `external_or_cloud_ip` — DNS✓ + CIDR✗
- `dpi_proxy_or_injection_suspected` — DNS✓ + CIDR✓ + TLS✗
- `dns_failed_or_blocked` — ошибка разрешения имени
- `blocked_or_unreachable` — сбой на всех этапах

---

## Особенности работы в Termux

NetProbe работает в unrooted Termux с учётом следующих ограничений:

| Ограничение | Обходной путь |
|-------------|--------------|
| Таймауты при TLS-рукопожатиях | Используйте `--skip-tls` в режиме DPI |
| Нестабильный `asyncio.getaddrinfo()` | Код автоматически фоллбэчит на `socket.getaddrinfo()` |
| Фильтрация портов 80/53 оператором | Увеличьте `--timeout`; сравнивайте результаты с/без туннеля |
| Пути с `~` не раскрываются в Python | Используйте абсолютные пути или `os.path.expanduser()` |

**Рекомендуемые флаги для мобильных сетей**:
```bash
--timeout 10.0 --concurrency 10 --skip-tls
```

---

## Архитектура

```
src/netprobe/
├── core/       # Классы целей: base, dns, http, https, ssh, dpi, manager
├── io/         # Парсинг и сериализация: parsers.py
├── config/     # Настройка логирования
└── cli/        # Точка входа: __main__.py (argparse + asyncio)
```

**Принципы проектирования**: OCP/LSP (Gang of Four), кооперативная многозадачность (PEP 3156), graceful degradation для ограниченных окружений.

Подробная схема классов и описание модулей — в `docs/architecture.md`.

---

## Тестирование

```bash
source .venv/bin/activate

# Запуск всех тестов
pytest tests/ -v

# Отчёт о покрытии для критических модулей
pytest --cov=netprobe.core.dns --cov=netprobe.core.http \
       --cov=netprobe.io.parsers --cov=netprobe.core.base \
       --cov-report=term-missing

# HTML-отчёт
pytest --cov=netprobe --cov-report=html:htmlcov
```

Структура тестов:
- `test_base.py` — валидация целей и инициализация
- `test_dns.py` — парсинг DNS-ответов (RFC 1035)
- `test_http.py` — баннер-граббинг и обработка таймаутов
- `test_parsers.py` — роутинг по портам и валидация ввода

---

## Вклад в проект

1. Форкните репозиторий
2. Создайте ветку: `git checkout -b feature/your-idea`
3. Добавьте тесты для новой функциональности
4. Убедитесь, что все тесты проходят: `pytest tests/ -q`
5. Отправьте Pull Request с понятным описанием изменений

**Стиль кода**: PEP 8, docstrings для публичных функций, тесты для новой логики.

---

## Лицензия

Распространяется под **лицензией MIT**. См. [LICENSE](LICENSE) для деталей.

> ⚠️ **Отказ от ответственности**: Использование NetProbe для сканирования сетей без явного разрешения может нарушать применимое законодательство. Тестируйте только ресурсы, которыми вы владеете, или на которые имеете письменное разрешение. Соблюдайте принципы минимального воздействия (NIST SP 800-115).

---

*Разработано для образовательных и исследовательских целей* • Python • asyncio • pytest • Termux • InfoSec
