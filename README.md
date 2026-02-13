# Confluence eToken API Client

Python-клиент (CLI + библиотека) для работы с **Confluence Server/Data Center** REST API.
Поддерживает несколько режимов аутентификации: Personal Access Token, ADFS (eToken, логин/пароль, клиентский сертификат, Kerberos), OAuth 2.0, cookie.

## Возможности

- CRUD-операции со страницами (создание, чтение, обновление, удаление)
- Поиск через CQL (Confluence Query Language)
- Управление пространствами (spaces)
- Загрузка и скачивание вложений (attachments)
- Опциональная проверка доступности хоста (VPN up?)
- Вывод в человекочитаемом формате или JSON (`-j`)
- 5 режимов аутентификации (token, ADFS x4, OAuth, cookie)

## Требования

- Python >= 3.9
- Для ADFS/eToken: VPN поднят на уровне ОС

## Установка

```bash
git clone <repo-url> && cd ConfluenceEtoken

python3 -m venv .venv
source .venv/bin/activate

# Базовая установка (token / OAuth / cookie)
pip install -e .

# С поддержкой ADFS eToken
pip install -e ".[adfs]"

# С поддержкой Kerberos
pip install -e ".[kerberos]"

# Для разработки (все зависимости + тесты)
pip install -e ".[dev]"
```

## Конфигурация

Скопируйте `.env.example` в `.env` и заполните нужные значения:

```bash
cp .env.example .env
```

Приоритет конфигурации: **аргументы CLI > переменные окружения > файл .env**

### Режимы аутентификации

Режим выбирается через `CONFLUENCE_AUTH_MODE` или `--auth-mode`, либо определяется автоматически по наличию переменных окружения.

#### Token (по умолчанию)

```dotenv
CONFLUENCE_BASE_URL=https://confluence.example.com
CONFLUENCE_TOKEN=your-token-here
```

#### ADFS — eToken (PKCS#11 сертификат)

```dotenv
CONFLUENCE_BASE_URL=https://confluence.example.com
CONFLUENCE_AUTH_MODE=adfs
ADFS_URL=https://adfs.example.com/adfs/services/trust/13/certificatemixed
ADFS_REALM=https://confluence.example.com
ADFS_AUTH_TYPE=certificate
PKCS11_LIB=/usr/lib/libeToken.so
PKCS11_PIN=1234
# PKCS11_SLOT=0
```

#### ADFS — логин/пароль

```dotenv
CONFLUENCE_AUTH_MODE=adfs
ADFS_URL=https://adfs.example.com/adfs/services/trust/13/usernamemixed
ADFS_REALM=https://confluence.example.com
ADFS_AUTH_TYPE=userpass
ADFS_USERNAME=DOMAIN\username
ADFS_PASSWORD=secret
```

#### ADFS — клиентский сертификат (PEM файлы, mTLS)

```dotenv
CONFLUENCE_AUTH_MODE=adfs
ADFS_URL=https://adfs.example.com/adfs/services/trust/13/certificatetransport
ADFS_REALM=https://confluence.example.com
ADFS_AUTH_TYPE=cert_file
ADFS_CERT_FILE=/path/to/client.pem
ADFS_CERT_KEY=/path/to/client.key
```

#### ADFS — Kerberos

```dotenv
CONFLUENCE_AUTH_MODE=adfs
ADFS_URL=https://adfs.example.com/adfs/services/trust/13/windowstransport
ADFS_REALM=https://confluence.example.com
ADFS_AUTH_TYPE=kerberos
# Требуется kinit перед использованием
```

#### OAuth 2.0 (client credentials)

```dotenv
CONFLUENCE_AUTH_MODE=oauth
OAUTH_TOKEN_URL=https://auth.example.com/oauth2/token
OAUTH_CLIENT_ID=your-client-id
OAUTH_CLIENT_SECRET=your-client-secret
# OAUTH_SCOPE=read write
```

#### Cookie

```dotenv
CONFLUENCE_AUTH_MODE=cookie
CONFLUENCE_SESSION_COOKIE=JSESSIONID=abc123
```

### Общие параметры

```dotenv
# Отключить проверку SSL (по умолчанию: true)
# CONFLUENCE_VERIFY_SSL=false

# Таймаут запросов в секундах (по умолчанию: 30)
# CONFLUENCE_TIMEOUT=30
```

## Использование CLI

### Глобальные флаги

```bash
confluence --check-vpn ...           # проверить доступность хоста перед запросами
confluence --env-file PATH ...       # указать путь к .env файлу
confluence -v ...                    # включить debug-логирование
confluence --auth-mode adfs ...      # явно указать режим аутентификации
confluence --adfs-auth-type userpass --adfs-username USER --adfs-password PASS ...
confluence --session-cookie "JSESSIONID=abc123" ...
```

### Страницы

```bash
# Получить страницу по ID
confluence page get 12345
confluence page get 12345 -j          # вывод в JSON

# Найти страницу по пространству и заголовку
confluence page find -s DEV -t "Моя страница"

# Создать страницу
confluence page create -s DEV -t "Новая страница" -b "<p>Содержимое</p>"
confluence page create -s DEV -t "Из файла" --body-file content.html
confluence page create -s DEV -t "Дочерняя" -b "<p>текст</p>" --parent-id 12345

# Обновить страницу
confluence page update 12345 -t "Новый заголовок"
confluence page update 12345 -b "<p>Новое содержимое</p>" -m "Причина изменения"
confluence page update 12345 --body-file updated.html

# Удалить страницу
confluence page delete 12345       # с подтверждением
confluence page delete 12345 -y    # без подтверждения
```

### Поиск

```bash
confluence search "type=page AND space=DEV" -l 10
confluence search "title~'встреча'" -j
```

### Пространства

```bash
confluence spaces                     # все пространства
confluence spaces --type global       # только глобальные
confluence spaces --type personal -j  # персональные в JSON
```

### Вложения

```bash
# Список вложений страницы
confluence attachment list 12345

# Загрузить файл
confluence attachment upload 12345 report.pdf -c "Квартальный отчёт"

# Скачать вложение
confluence attachment download 12345 report.pdf
confluence attachment download 12345 report.pdf -d /tmp/reports/
```

## Использование как библиотеки

```python
from confluence_client import ConfluenceClient, load_config

config = load_config()  # из .env / переменных окружения
client = ConfluenceClient(config, check_vpn=True)

# Получить страницу
page = client.get_page("12345")
print(page.title, page.version)

# Найти по заголовку
page = client.get_page_by_title("DEV", "Моя страница")

# Создать страницу
new_page = client.create_page("DEV", "Заголовок", "<p>Тело страницы</p>")

# Обновить
updated = client.update_page("12345", body="<p>Новое содержимое</p>")

# Поиск через CQL
results = client.search("type=page AND space=DEV", limit=50)
for r in results.results:
    print(r.title, r.space_key)

# Пространства
spaces = client.get_spaces(type="global")

# Вложения
attachments = client.get_attachments("12345")
client.upload_attachment("12345", "file.pdf", comment="Описание")
client.download_attachment("12345", "file.pdf", dest="/tmp/")
```

### Пример: ADFS аутентификация

```python
from confluence_client import ConfluenceClient, load_config

# Через переменные окружения
config = load_config(
    auth_mode="adfs",
    adfs_url="https://adfs.example.com/adfs/services/trust/13/certificatemixed",
    adfs_realm="https://confluence.example.com",
    pkcs11_lib="/usr/lib/libeToken.so",
    # pkcs11_pin запросит интерактивно, если не указан
)
client = ConfluenceClient(config)
```

### Пример: OAuth 2.0

```python
config = load_config(
    auth_mode="oauth",
    oauth_token_url="https://auth.example.com/oauth2/token",
    oauth_client_id="my-app",
    oauth_client_secret="secret",
)
client = ConfluenceClient(config)
```

### Обработка ошибок

```python
from confluence_client import (
    ConfluenceError,
    AuthenticationError,
    NotFoundError,
    ConnectivityError,
    TokenError,
    ADFSError,
    APIError,
)

try:
    page = client.get_page("99999")
except NotFoundError:
    print("Страница не найдена")
except AuthenticationError:
    print("Неверный или истёкший токен")
except TokenError:
    print("Ошибка доступа к eToken (неверный PIN?)")
except ADFSError:
    print("Ошибка ADFS аутентификации")
except ConnectivityError:
    print("Хост недоступен — проверьте VPN")
except APIError as e:
    print(f"Ошибка API: HTTP {e.status_code}")
```

## Структура проекта

```
ConfluenceEtoken/
├── pyproject.toml              # Метаданные проекта и зависимости
├── .env.example                # Шаблон конфигурации (все режимы)
├── .gitignore
├── CLAUDE.md                   # Инструкции для разработки
├── architecture.md             # Подробная архитектура
├── README.md
├── confluence_client/
│   ├── __init__.py             # Публичный API (15 экспортов)
│   ├── exceptions.py           # Иерархия исключений (7 классов)
│   ├── config.py               # ConfluenceConfig + load_config()
│   ├── models.py               # Модели данных (Page, Space, Attachment, ...)
│   ├── connectivity.py         # Проверка доступности хоста
│   ├── client.py               # ConfluenceClient — ядро + auth dispatcher
│   ├── cli.py                  # Click CLI (22 опции в root group)
│   ├── adfs_auth.py            # ADFS WS-Trust (4 типа, PKCS#11, XML-DSIG)
│   └── oauth_auth.py           # OAuth 2.0 client credentials
└── tests/
    ├── conftest.py             # Общие фикстуры
    ├── test_adfs_auth.py       # 39 тестов ADFS
    ├── test_oauth_auth.py      # 4 теста OAuth
    ├── test_client.py          # 16 тестов клиента
    ├── test_config.py          # 30 тестов конфигурации
    ├── test_connectivity.py    # 2 теста связи
    └── test_cli.py             # 19 тестов CLI
```

119 тестов, ~89% покрытия кода.

## Тестирование

```bash
# Все тесты с покрытием
pytest --cov=confluence_client tests/ -v

# Конкретный файл
pytest tests/test_client.py -v

# Конкретный тест
pytest tests/test_client.py::TestGetPage::test_success -v

# Smoke test (с реальным окружением)
confluence --check-vpn spaces
confluence --auth-mode adfs --adfs-auth-type certificate spaces
```

## Лицензия

MIT
