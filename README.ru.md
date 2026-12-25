# Passwork Dual-MCP Broker

[English](README.md) | [Русский](README.ru.md)

[![CI](https://github.com/Lelushka/passwork-broker/actions/workflows/ci.yml/badge.svg)](https://github.com/Lelushka/passwork-broker/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lelushka/passwork-broker)](https://github.com/Lelushka/passwork-broker/releases)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-purple)
![Passwork 7.8.2](https://img.shields.io/badge/Passwork-7.8.2-brightgreen)
![Cross-Platform Keyring](https://img.shields.io/badge/keyring-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)

Локальный кроссплатформенный брокер для **Passwork 7.8.2**, который разделяет работу с секретами на два изолированных профиля **Model Context Protocol (MCP)** поверх системного хранилища ключей ОС (**`keyring`**: Windows Credential Manager DPAPI, macOS Keychain, Linux Secret Service) и системного хранилища сертификатов (**`truststore`**):

1. **`passwork-broker mcp-ingest`** — для **любого MCP-совместимого агента/харнеса** (при вставке сырых кредов рекомендуется использовать с локальной/доверенной моделью). Вы передаёте в чат любые креды текстом (`.env`, доступы к БД, API-токены, SSH-ключи, bootstrap-токены Passwork) — агент структурирует их и сохраняет в Passwork (а bootstrap-токены Passwork — в системное хранилище ключей ОС). Все правила оформления, жёсткая валидация полей (включая запрет токенов в `login`), поиск дублей в целевом сейфе, защита от дублей папок и подтверждение пользователя встроены **внутри самого MCP-сервера** — отдельные файлы правил не требуются.
2. **`passwork-broker mcp-blind`** — для **любого MCP-совместимого агента/харнеса** (оптимально для облачных моделей и повседневной работы без раскрытия секретов). Модель видит **только метаданные** (`id`, название, URL, теги, описание, имена custom-полей и плейсхолдеры `{{pw:<id>:<field>}}`), умеет «вслепую» выполнять HTTP-запросы и CLI-команды с авто-маскированием `[REDACTED]`, а также генерировать и перехватывать новые секреты напрямую в Passwork.
3. **`passwork-broker run-mcp` / `proxy-mcp`** — встроенные zero-secret обёртки для подключения сторонних локальных (`stdio`) и удалённых (`Streamable HTTP`) MCP-серверов в конфиге `mcpServers` любого харнеса без хранения токенов на диске и с доверием корпоративным сертификатам ОС (`truststore`).

> Оба профиля работают по стандартному протоколу MCP поверх `stdio` и могут использоваться как по отдельности, так и **рядом друг с другом** в одном `mcpServers`. **Удаление записей и папок строго запрещено в обоих MCP-профилях** — инструментов удаления нет нигде.

---

## Архитектура и структура проекта

```text
passwork-broker/
├── LICENSE
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── pyproject.toml
├── README.md
├── README.ru.md
├── .github/workflows/
│   ├── ci.yml
│   └── release.yml
├── src/passwork_broker/
│   ├── cli.py                # CLI-точки входа: setup, doctor, mcp-blind, mcp-ingest, run-mcp, proxy-mcp
│   ├── keystore.py           # Кроссплатформенное хранилище ОС (Windows DPAPI, macOS Keychain, Linux Secret Service)
│   ├── tls.py                # Системное хранилище CA-сертификатов ОС через truststore
│   ├── passwork_adapter.py   # Адаптер к Passwork 7.8.2 API v1 (санитизация метаданных, плейсхолдеры, папки, без удаления)
│   ├── mcp_common.py         # Компактный JSON, сжатие JSON-схем, скрытие input в Pydantic и редакция bootstrap-токенов
│   ├── mcp_blind.py          # Blind MCP-сервер для любого MCP-харнеса (слепое выполнение, бюджет заголовков/тела)
│   ├── mcp_ingest.py         # Ingest MCP-сервер для любого MCP-харнеса (валидация, антидубли, elicitation + confirm_action)
│   ├── mcp_wrappers.py       # Обёртки run-mcp (stdio) и proxy-mcp (Streamable HTTP)
│   ├── guardrails.py         # Парсинг {{pw:...}}, Domain Binding и захват новых секретов
│   ├── redactor.py           # Авто-маскирование секретов (raw, Base64/URL-safe, URL/quote_plus, HTML, JSON, PEM)
│   ├── generators.py         # Криптостойкая генерация паролей, API-токенов и SSH-ключей Ed25519
│   ├── secret_detection.py   # Детектор токенов/секретов по префиксам и энтропии, проверка хостов, подсказка login
│   ├── ingest_validation.py  # Жёсткая валидация полей для passwork_save_item / passwork_update_item
│   ├── dedup.py              # Поиск дублей записей в целевом сейфе и защита от дублей соседних папок
│   ├── confirmation.py       # Детектор перезаписи секретов, отпечаток состояния и AES-256-GCM хранилище подтверждений
│   └── ingest_policy.py      # Совместимый публичный фасад для всех модулей политики ingest
└── tests/
    ├── test_guardrails.py
    ├── test_ingest_policy.py
    ├── test_mcp_blind.py
    ├── test_mcp_ingest.py
    ├── test_mcp_wrappers.py
    ├── test_passwork_adapter.py
    └── test_redactor.py
```

---

## 1. Настройка сервисного аккаунта в Passwork 7.8.2

1. Откройте **Управление пользователями → Сервисные аккаунты** и создайте отдельный сервисный аккаунт (например, `ai-broker`).
2. Создайте для него **Access Token** и **Refresh Token** (и сохраните **Master Key**, если включено клиентское шифрование).
3. Настройте **Доступы** по принципу минимальных привилегий:
   - Для боевых/чувствительных сейфов, откуда агент только читает: **`Только чтение` (`Read only`)**.
   - Для выделенного сейфа/папки, куда локальный агент и слепой захват складывают новые креды (например, `AI-Inbox`): **`Чтение и редактирование` (`Read and edit`)**.
   - Ко всем остальным сейфам: **`Запрещен` (`Forbidden`)** или не подключать.

---

## 2. Установка

Требуется Python **3.10+** (Windows, macOS или Linux).

### Linux / macOS

```bash
git clone https://github.com/Lelushka/passwork-broker.git
cd passwork-broker
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
passwork-broker doctor
```

### Windows (PowerShell)

```powershell
git clone https://github.com/Lelushka/passwork-broker.git
cd passwork-broker
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\passwork-broker.exe doctor
```

Сохранить bootstrap-токены Passwork в системное хранилище ключей ОС можно напрямую из терминала без участия модели:

```bash
passwork-broker setup
```

---

## 3. Подключение `mcp-ingest` в любом MCP-харнесе

Добавьте сервер `passwork-ingest` в секцию `mcpServers` любого MCP-совместимого агента:

```json
{
  "mcpServers": {
    "passwork-ingest": {
      "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
      "args": ["mcp-ingest"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

*(На Linux/macOS укажите путь `.venv/bin/passwork-broker`. Переменная `"PYTHONUTF8": "1"` гарантирует корректную UTF-8 кодировку `stdio` на Windows.)*

Примеры конфигов в популярных харнесах: **Antigravity** (`~/.gemini/config/mcp_config.json`), **Claude Code** (`.mcp.json` или `claude mcp add`), **Cursor** (`~/.cursor/mcp.json`), **Claude Desktop** (`claude_desktop_config.json`), **Cline / Kilo Code / Roo Code** (`mcp_settings.json`), а также любой другой `stdio`-клиент (Windsurf, Codex CLI, OpenCode, Continue, Zed и т.д.).

### Рекомендуемая настройка Auto-Approve (важно!)

В любом MCP-клиенте без нативной поддержки MCP Elicitation:
- Обычные инструменты можно безопасно оставить на автоподтверждении (`passwork_list_vaults`, `passwork_list_folders`, `passwork_create_folder`, `passwork_rename_folder`, `passwork_move_folder`, `passwork_move_item`, `passwork_search`, `passwork_get_metadata`, `passwork_save_item`, `passwork_update_item`).
- **Оставьте БЕЗ автоподтверждения инструмент `passwork_confirm_action` (`destructiveHint=True`)** (и опционально `passwork_configure_connection`).

Почему это критично: `passwork_save_item` и `passwork_update_item` **не принимают** токен подтверждения напрямую. При подозрении на дубль или перезаписи существующего секрета сервер шифрует подготовленную операцию в памяти эфемерным ключом **AES-256-GCM** (одноразовый токен, TTL 300 с, лимит 128 записей) и требует вызвать отдельный инструмент `passwork_confirm_action(confirm_token)`. Слабая или чрезмерно автономная модель **не может самоподтвердить** опасное действие в обход пользователя и **экономит токены**, не пересылая повторно всю карточку с секретом.

### Встроенные правила и проверки внутри `passwork-ingest`

Отдельные файлы правил для агента **не требуются**:

- **Обязательность всех полей при сохранении (`passwork_save_item`):**
  - `name` — сервис + роль/назначение (минимум 2 слова, без жёсткого regex, например: `GitLab — CI Deploy Token (prod)`).
  - `login` — реальный логин/email, а для токен-авторизации — понятный логический идентификатор сервиса (например, `gitlab-ci-token`). Блокирует дублирование пароля/секрета, известные префиксы токенов (`glpat-`, `ghp_`, `sk-`, `xox*`, JWT, PEM, `Bearer ...`), длинные hex/base64/высокоэнтропийные строки, URL, SSH-ключи и заглушки (`token`, `none`, `n/a`), возвращая `suggested_login`.
  - `password` **или** хотя бы одно custom-поле с `type="password"` (пароль из одних пробелов и чувствительные custom-поля с `type="text"` отклоняются).
  - `url` — валидный URL со схемой и хостом (`https://gitlab.example.com`, `postgres://db.internal.example:5432`) для Domain Binding; встроенные `user:pass@host` и сырые секреты в URL запрещены.
  - `tags` — минимум 2 уникальных тега в `lowercase` без пробелов (сервис + тип + окружение, например `["gitlab", "pat", "prod"]`; доп. хосты через `allow-host:<host>`).
  - `description` — минимум 10 осмысленных символов с назначением и форматом авторизации, без дублирования `name` и без сырых секретов.
  - Все ошибки валидации возвращаются одним компактным списком за один вызов.
- **Просмотр карточки перед обновлением (`passwork_get_metadata`):** возвращает полные санитизированные метаданные (`description`, `url`, `tags`, `custom_fields`, плейсхолдеры) без раскрытия сырых секретов и логина.
- **Проверка дублей в целевом сейфе:** `passwork_save_item` ищет похожие записи **только в целевом `vault_id`** (по названию, URL/хосту, `host+login` и контексту, различая разные окружения `prod`/`dev`/`staging`/`test` на разных хостах).
- **Гигиена папок:** `passwork_create_folder` запрещает создание соседней папки-дубля (без учёта регистра и лишних пробелов, включая кириллицу) внутри одного `(vault_id, parent_folder_id)` и возвращает `existing_folder` для переиспользования.
- **Гибридное подтверждение (MCP Elicitation + `passwork_confirm_action`):**
  - Требуется для создания при подозрении на дубль (`passwork_save_item`) и перезаписи/удаления существующего секрета (`passwork_update_item`). Обновление только метаданных проходит сразу.
  - Если клиент поддерживает **нативный MCP Elicitation (form mode)** — запрос уходит напрямую в UI клиента.
  - Иначе — используется выделенный `passwork_confirm_action(confirm_token)` с проверкой оптимистичной блокировки (`existing_secret_fingerprint`), чтобы случайно не перетереть изменённый извне секрет.
- **Полная редакция ошибок:** bootstrap-токены Passwork (`access_token`, `refresh_token`, `master_key`) и секреты карточки маскируются на всех путях ошибок всех инструментов.

---

## 4. Подключение `mcp-blind` в любом MCP-харнесе

Добавьте `passwork-blind` в секцию `mcpServers` любого MCP-совместимого агента (оба профиля — `passwork-blind` и `passwork-ingest` — можно установить рядом в одном конфиге):

```json
{
  "mcpServers": {
    "passwork-blind": {
      "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
      "args": ["mcp-blind"],
      "env": {
        "PYTHONUTF8": "1"
      }
    },
    "passwork-ingest": {
      "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
      "args": ["mcp-ingest"],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

> **Граница доверия при совместной установке:** используйте `passwork-blind` для повседневной работы без раскрытия секретов с любой моделью. Передавайте сырые креды в `passwork-ingest` только при работе с локальной/доверенной моделью (при этом сами ответы `passwork-ingest` никогда не возвращают сохранённые секреты и логины).

### Рекомендуемое правило для слепого использования

```text
Для работы с паролями, токенами, API-ключами и доступами к БД/SSH используй только инструменты MCP-сервера passwork-blind:
- Сначала ищи записи через passwork_search (возвращает краткую сводку с metadata_complete: false), затем вызывай passwork_get_metadata(item_id), чтобы получить полное описание, custom_fields и плейсхолдеры {{pw:<id>:<field>}}.
- Для HTTP/HTTPS-запросов предпочитай http_request_with_secret (системные сертификаты ОС, Domain Binding и {{pw:<id>:basic_auth}}), а exec_with_secret используй только для локальных CLI/БД/SSH.
- Для подключения других MCP-серверов к Passwork в mcp_config.json используй встроенные команды passwork-broker run-mcp и passwork-broker proxy-mcp, не создавая самодельных скриптов.
- Для создания новых паролей, API-токенов или SSH-ключей используй passwork_create_generated или capture_to_passwork.
- Никогда не проси пользователя прислать секреты в чат и не пытайся извлечь токены Passwork из системного хранилища ключей ОС.
```

---

## 5. Плейсхолдеры, защита и экономия токенов (`mcp-blind`)

- **Плейсхолдеры:** `{{pw:<item_id>:password}}`, `{{pw:<item_id>:login}}`, `{{pw:<item_id>:basic_auth}}` (вычисляемый `Basic base64(login:password)`), `{{pw:<item_id>:url}}`, `{{pw:<item_id>:custom.<имя_поля>}}`.
- **Корпоративные SSL-сертификаты:** при запуске `passwork-broker` автоматически подключает системное хранилище сертификатов ОС (Windows/macOS/Linux) через `truststore` для API Passwork, `http_request_with_secret` и `proxy-mcp`.
- **Domain Binding:** если у записи заполнено поле `url` (например, `https://gitlab.example.com`), `http_request_with_secret` и `proxy-mcp` отправят секрет только на этот хост или его поддомены (для IPv4/IPv6 — строгое совпадение; IDN/punycode нормализуется; редиректы отключены). Дополнительные хосты разрешаются тегом `allow-host:api.example.com`.
- **Авто-маскирование:** сырые секреты, полезная нагрузка после `Basic`/`Bearer`/`Token`/`ApiKey`/`OAuth`/`Bot`/`Digest`, пары `login:password`, Base64 / URL-safe Base64 (с padding и без), URL-encoded / `quote_plus`, HTML-escaped, JSON-escaped, строки PEM-ключей и bootstrap-токены Passwork автоматически заменяются на `[REDACTED]` в заголовках, теле HTTP, `stdout`, `stderr` и всех ошибках — строго **до** обрезки.
- **Захват новых секретов (`capture_to_passwork`):** сохраняет свежевыданный токен из JSON-ответа (`json_path: "$.token"` работает для HTTP и JSON-вывода CLI) или `stdout` (`regex: "TOKEN=(\\S+)"`) сразу в Passwork, возвращая агенту только `[SAVED -> pw:<new_item_id>]`.
- **Оптимизация токенов и бюджета контекста:**
  - Компактный UTF-8 JSON (`ensure_ascii=False`, без отступов), отключён дублирующий `structuredContent`/`outputSchema`, из JSON Schema удалены `title`, `"default": null` и `"additionalProperties": true`, в Pydantic включён `hide_input_in_errors=True`.
  - `passwork_search` по умолчанию возвращает до 20 записей (макс. 100), убирает `null`-поля неполной сводки (сохраняя `metadata_complete: false`) и опускает `"hint"`, когда `count == 0` или метаданные полные.
  - `http_request_with_secret` ограничивает гигантские HTTP-заголовки (512 символов/заголовок, 4096 символов суммарно с сохранением ключевых заголовков вроде `content-type` и `x-request-id`) и тело ответа (`max_body_chars`, по умолчанию 16000) строго **после** захвата и редакции, а также опускает `"capture"`, если захват не запрашивался.
  - `exec_with_secret` ограничивает `stdout`/`stderr` (`max_output_chars`, по умолчанию 16000) строго **после** захвата и редакции и опускает `"capture"`, когда захват не используется.

---

## 6. Подключение сторонних MCP-серверов через Passwork (`run-mcp` и `proxy-mcp`)

- **`run-mcp`** — для локальных `stdio`-серверов (подставляет переменные окружения в память и маскирует `stderr`):

```json
"gitlab": {
  "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
  "args": [
    "run-mcp",
    "--env-secret", "GITLAB_PERSONAL_ACCESS_TOKEN=<item_id>:password",
    "--env", "GITLAB_API_URL=https://gitlab.example.com/api/v4",
    "--env", "NODE_OPTIONS=--use-system-ca",
    "--",
    "node",
    "path/to/mcp-gitlab/build/index.js"
  ]
}
```

- **`proxy-mcp`** — для удалённых `Streamable HTTP` MCP-серверов (поддерживает `--auth-mode basic|header|bearer`, Domain Binding, `truststore`, SSE и `Mcp-Session-Id`):

```json
"jenkins": {
  "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
  "args": [
    "proxy-mcp",
    "--url", "https://jenkins.example.com/mcp-server/mcp",
    "--item-id", "<item_id>",
    "--auth-mode", "basic"
  ]
}
```

---

## 7. Тесты, безопасность и вклад в проект

```bash
pytest -v
ruff check src tests
```

- Модель угроз и сообщение об уязвимостях: [SECURITY.md](SECURITY.md)
- Руководство для контрибьюторов: [CONTRIBUTING.md](CONTRIBUTING.md)
- История релизов: [CHANGELOG.md](CHANGELOG.md)
- Лицензия: [MIT](LICENSE)
