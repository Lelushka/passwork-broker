# Passwork Dual-MCP Broker

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-purple)
![Passwork 7.8.2](https://img.shields.io/badge/Passwork-7.8.2-green)
![Windows DPAPI](https://img.shields.io/badge/keystore-Windows%20DPAPI-lightgrey)

Локальный брокер для **Passwork 7.8.2**, который разделяет работу с секретами на два изолированных MCP-профиля поверх **Windows Credential Manager (DPAPI)**:

1. **`passwork-broker mcp-ingest`** — для **Kilo Code (VS Code с локальной моделью)**. Вы сбрасываете в локальный чат любые креды текстом (`.env`, доступы к БД, API-токены, SSH-ключи, токены самого Passwork) — локальная модель структурирует их и сохраняет в Passwork (а bootstrap-токены Passwork — в Windows Credential Manager).
2. **`passwork-broker mcp-blind`** — для **Antigravity (облачный агент)**. Облачная модель видит **только метаданные** (`id`, название, URL, теги, описание и имена плейсхолдеров `{{pw:<id>:<field>}}`), умеет «вслепую» выполнять HTTP-запросы и CLI-команды с авто-маскированием `[REDACTED]`, а также генерировать и перехватывать новые секреты напрямую в Passwork.
3. **`passwork-broker run-mcp` / `proxy-mcp`** — встроенные zero-secret обёртки для подключения сторонних локальных (`stdio`) и удалённых (`Streamable HTTP`) MCP-серверов в `mcp_config.json` без хранения токенов на диске и с доверием корпоративным сертификатам Windows (`truststore`).

> Удаление записей запрещено в **обоих** профилях.

---

## Архитектура и структура проекта

```text
passwork-broker/
├── pyproject.toml
├── README.md
├── src/passwork_broker/
│   ├── cli.py                # CLI-точка входа (setup, doctor, mcp-blind, mcp-ingest, run-mcp, proxy-mcp)
│   ├── keystore.py           # Хранение bootstrap-токенов Passwork в Windows Credential Manager (DPAPI)
│   ├── passwork_adapter.py   # Адаптер к Passwork API (поиск, метаданные, папки, перемещение и обновление без удаления)
│   ├── mcp_blind.py          # MCP-сервер для облачного агента (слепое выполнение, генерация и организация папок/записей)
│   ├── mcp_ingest.py         # MCP-сервер для локальной модели (приём, структурирование и организация папок/записей)
│   ├── mcp_wrappers.py       # Обёртки run-mcp (stdio) и proxy-mcp (Streamable HTTP)
│   ├── guardrails.py         # Domain Binding, подстановка {{pw:...}} и захват новых секретов
│   ├── redactor.py           # Авто-маскирование секретов (raw, Base64, URL, JSON, PEM)
│   ├── generators.py         # Криптостойкая генерация паролей, токенов и SSH-ключей
│   └── tls.py                # Подключение системного хранилища сертификатов Windows (truststore)
└── tests/
    ├── test_guardrails.py
    ├── test_mcp_blind.py
    ├── test_mcp_ingest.py
    ├── test_mcp_wrappers.py
    └── test_redactor.py
```

---

## 1. Настройка сервисного аккаунта в Passwork 7.8.2

1. Откройте **Управление пользователями → Сервисные аккаунты** и создайте отдельный сервисный аккаунт (например, `ai-broker`).
2. Создайте для него Access/Refresh токены (и сохраните Master Key, если включено клиентское шифрование).
3. Настройте **Доступы** к сейфам/папкам:
   - Для боевых/чувствительных сейфов, откуда агент только читает: **`Только чтение` (`Read only`)**.
   - Для выделенного сейфа/папки, куда Kilo Code и Antigravity складывают новые креды (например, `AI-Agent` / `AI-Inbox`): **`Чтение и редактирование` (`Read and edit`)**.
   - Ко всем остальным сейфам: **`Запрещен` (`Forbidden`)** или не подключать.

---

## 2. Установка в проект

```powershell
cd C:\path\to\passwork-broker
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Проверка:
```powershell
.\.venv\Scripts\passwork-broker.exe doctor
```

---

## 3. Подключение в Kilo Code (VS Code, локальная модель)

Добавьте сервер `passwork-ingest` в конфигурацию MCP Kilo Code (`mcp_settings.json` в настройках расширения Kilo Code):

```json
{
  "mcpServers": {
    "passwork-ingest": {
      "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
      "args": ["mcp-ingest"]
    }
  }
}
```

### Короткая инструкция для локальной модели в Kilo Code
Добавьте это в Custom Instructions / System Prompt Kilo Code (или в правила рабочего пространства, где открыта локальная модель):

```text
У тебя подключён MCP-сервер passwork-ingest для сохранения учётных данных в Passwork.
1. Если пользователь передаёт токены подключения к самому Passwork (host, access_token, refresh_token, master_key) — вызови passwork_configure_connection.
2. Перед сохранением новых кредов вызови passwork_list_vaults / passwork_list_folders и passwork_search, чтобы не создавать дубликаты.
3. При вызове passwork_save_item или passwork_update_item:
   - всегда заполняй url (это включает Domain Binding для облачного агента);
   - API-токены, PAT, пароли, приватные ключи и auth-заголовки клади в password (не в login);
   - в login клади только имя пользователя / email (тогда работает {{pw:<id>:basic_auth}});
   - добавляй понятные tags (например: prod, postgres, gitlab, api) и description с назначением и форматом использования;
   - нестандартные параметры (host, port, database, region, api_key) клади в customs с type="text" для несекретных и type="password" для секретных полей.
4. После сохранения сообщи пользователю только id записи, сейф и название, не повторяя пароли лишний раз.
```

> **Альтернатива:** вы также можете положить токены Passwork напрямую через терминал без участия модели:
> ```powershell
> .\.venv\Scripts\passwork-broker.exe setup
> ```

---

## 4. Подключение в Antigravity (облачная модель)

Добавьте `passwork-blind` в `~/.gemini/config/mcp_config.json` (на Windows: `C:\Users\<USER>\.gemini\config\mcp_config.json`):

```json
{
  "mcpServers": {
    "passwork-blind": {
      "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
      "args": ["mcp-blind"]
    }
  }
}
```

### Рекомендуемое правило для Antigravity
```text
Для работы с паролями, токенами, API-ключами и доступами к БД/SSH используй только инструменты MCP-сервера passwork-blind:
- Сначала ищи записи через passwork_search (возвращает краткую сводку с metadata_complete: false), затем обязательно вызывай passwork_get_metadata(item_id), чтобы получить полное описание, has_password, custom_fields и все плейсхолдеры {{pw:<id>:<field>}}.
- Для HTTP/HTTPS-запросов предпочитай http_request_with_secret (поддерживает системные сертификаты Windows, Domain Binding и {{pw:<id>:basic_auth}}), а exec_with_secret используй для локальных CLI/БД/SSH.
- Для подключения других MCP-серверов к Passwork в mcp_config.json используй встроенные команды passwork-broker run-mcp и passwork-broker proxy-mcp, не создавая самодельных скриптов.
- Для создания новых паролей, API-токенов или SSH-ключей используй passwork_create_generated или capture_to_passwork.
- Никогда не проси пользователя прислать секреты в чат и не пытайся извлечь токены Passwork из Windows Credential Manager.
```

---

## 5. Плейсхолдеры и защитные механизмы (`mcp-blind`)

- **Плейсхолдеры:** `{{pw:<item_id>:password}}`, `{{pw:<item_id>:login}}`, `{{pw:<item_id>:basic_auth}}` (вычисляемый `Basic base64(login:password)`), `{{pw:<item_id>:url}}`, `{{pw:<item_id>:custom.<имя_поля>}}`.
- **Сводка поиска vs полная карточка:** API поиска Passwork не возвращает `password`, `description` и `customs`, поэтому `passwork_search` честно возвращает `metadata_complete: false` и `null` для неизвестных полей. Полные метаданные и список плейсхолдеров всегда запрашиваются через `passwork_get_metadata`.
- **Корпоративные SSL-сертификаты:** при запуске `passwork-broker` автоматически подключает системное хранилище сертификатов Windows через `truststore` (работает для API Passwork, `http_request_with_secret` и `proxy-mcp`).
- **Domain Binding:** если у записи заполнено поле `url` (например, `https://gitlab.company.ru`), `http_request_with_secret` и `proxy-mcp` отправят секрет только на этот хост или его поддомены. Дополнительные хосты можно разрешить тегом `allow-host:api.company.ru`.
- **Авто-маскирование:** любые совпадения секретов (raw, часть после `Basic`/`Bearer`/`Token`, `login:password`, Base64, URL-encoded, JSON-escaped, строки PEM-ключей) автоматически заменяются на `[REDACTED]` в ответах HTTP, `stdout`, `stderr` и сообщениях об ошибках.
- **Захват новых секретов (`capture_to_passwork`):** позволяет сохранить свежевыданный токен из JSON-ответа (`json_path: "$.token"`) или `stdout` (`regex: "TOKEN=(\\S+)"`) сразу в Passwork, возвращая агенту только `[SAVED -> pw:<new_item_id>]`.

---

## 6. Подключение сторонних MCP-серверов через Passwork (`run-mcp` и `proxy-mcp`)

В `mcp_config.json` можно запускать любые сторонние MCP-серверы без секретов на диске:

- **`run-mcp`** — для локальных `stdio`-серверов (подставляет переменные окружения в память и маскирует `stderr`):
```json
"gitlab": {
  "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
  "args": [
    "run-mcp",
    "--env-secret", "GITLAB_PERSONAL_ACCESS_TOKEN=<item_id>:password",
    "--env", "GITLAB_API_URL=https://gitlab.company.ru/api/v4",
    "--env", "NODE_OPTIONS=--use-system-ca",
    "--",
    "node",
    "path/to/mcp-gitlab/build/index.js"
  ]
}
```

- **`proxy-mcp`** — для удалённых `Streamable HTTP` MCP-серверов (поддерживает `--auth-mode basic|header|bearer`, Domain Binding, `truststore` и `Mcp-Session-Id`):
```json
"jenkins": {
  "command": "C:\\path\\to\\passwork-broker\\.venv\\Scripts\\passwork-broker.exe",
  "args": [
    "proxy-mcp",
    "--url", "https://jenkins.company.ru/mcp-server/mcp",
    "--item-id", "<item_id>",
    "--auth-mode", "basic"
  ]
}
```

---

## 7. Проверка тестами

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
