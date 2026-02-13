# PKCS#11 + HTTPS: Как всё работает

## Что такое PKCS#11

PKCS#11 (Cryptoki) — стандартный API для работы с аппаратными криптографическими устройствами:
смарт-карты, USB-токены (Рутокен, eToken), HSM.

Главный принцип: **приватный ключ никогда не покидает устройство**.
Все криптографические операции (подпись, расшифровка) выполняются внутри токена.

## Архитектура

```
Python-скрипт (demo_mtls_requests.py)
    │
    ├── python-pkcs11          ← Python-обёртка над PKCS#11 C API
    │       │
    │       └── libpkcs11.so   ← Нативная библиотека производителя токена
    │               │
    │               └── USB-токен / смарт-карта / HSM
    │
    ├── cryptography           ← Парсинг X.509 сертификатов (DER → PEM)
    │
    └── requests               ← HTTPS запросы
```

---

## Flow скрипта

```
main()
  │
  ├── 1. open_token_session(lib, pin)
  │       │
  │       ├── pkcs11.lib(path)              загрузить .so/.dll библиотеку
  │       ├── lib.get_tokens()              найти доступные токены
  │       └── token.open(user_pin=pin)      открыть сессию (аутентификация по PIN)
  │
  ├── 2. get_certificate_info(session)
  │       │
  │       ├── session.get_objects({          поиск объектов на токене по фильтру:
  │       │     CLASS: CERTIFICATE,            - класс = сертификат
  │       │     CERTIFICATE_TYPE: X_509        - тип = X.509
  │       │   })
  │       │
  │       ├── cert[Attribute.VALUE]          получить DER-байты сертификата
  │       ├── cert[Attribute.ID]             получить ID (связывает серт с ключом)
  │       │
  │       └── x509.load_der_x509_certificate(der)   парсинг через cryptography:
  │             ├── subject, issuer                   субъект, издатель
  │             ├── not_valid_before/after             срок действия
  │             └── public_bytes(PEM)                  конвертация DER → PEM
  │
  ├── 3. test_signing(session, cert_id)
  │       │
  │       ├── session.get_objects({          найти приватный ключ по тому же ID
  │       │     CLASS: PRIVATE_KEY,
  │       │     ID: cert_id
  │       │   })
  │       │
  │       └── private_key.sign(              подпись выполняется ВНУТРИ ТОКЕНА:
  │             data,                          данные уходят на устройство,
  │             mechanism=SHA256_RSA_PKCS       подпись возвращается обратно
  │           )
  │
  └── 4. https_request(url, ca_cert, no_verify)
          │
          ├── verify = ca_cert / True / False    выбор режима проверки SSL:
          │     --ca ca.pem  → доверять CA        для самоподписанных серверов
          │     --no-verify  → отключить           только для тестов!
          │     (default)    → системные CA        стандартное поведение
          │
          └── requests.get(url, verify=...)      HTTPS запрос (серверный TLS)
```

---

## Как объекты хранятся на токене

Токен содержит объекты трёх классов, связанных общим `ID`:

```
┌─────────────────────────────────────┐
│             PKCS#11 Token           │
│                                     │
│  ┌───────────┐   ID: 0x01          │
│  │Certificate│──────────────┐       │
│  │  (X.509)  │              │       │
│  └───────────┘              │       │
│                         связь по ID │
│  ┌───────────┐              │       │
│  │Private Key│──────────────┘       │
│  │(RSA/ECDSA)│  ID: 0x01           │
│  └───────────┘  ← не извлекается!  │
│                                     │
│  ┌───────────┐                      │
│  │Public Key │  ID: 0x01           │
│  └───────────┘                      │
└─────────────────────────────────────┘
```

| Атрибут | Описание |
|---|---|
| `Attribute.ID` | Байтовый идентификатор, одинаковый у связанных объектов |
| `Attribute.VALUE` | Для сертификата — DER-байты; для ключей — недоступно |
| `Attribute.LABEL` | Человекочитаемая метка (может быть `bytes` или `str`) |
| `Attribute.KEY_TYPE` | Тип ключа (RSA, EC и т.д.) |

---

## Особенности кода

### Доступ к атрибутам — только через `[]`

```python
# ПРАВИЛЬНО:
cert_der = cert[pkcs11.Attribute.VALUE]

# НЕПРАВИЛЬНО (AttributeError — нет метода .get()):
cert_der = cert.get(pkcs11.Attribute.VALUE, b"")
```

PKCS#11 объекты — не словари. Если атрибут может отсутствовать:

```python
try:
    label = obj[pkcs11.Attribute.LABEL]
except (pkcs11.exceptions.AttributeTypeInvalid, KeyError):
    label = b"<unknown>"
```

### Session — context manager

```python
token, session = open_token_session(lib, pin)
with session:
    # работа с токеном
# session.close() вызовется автоматически
```

### Поиск объектов — через dict-фильтр

```python
session.get_objects({
    pkcs11.Attribute.CLASS: pkcs11.ObjectClass.CERTIFICATE,
    pkcs11.Attribute.CERTIFICATE_TYPE: pkcs11.CertificateType.X_509,
})
```

Возвращает итератор. Оборачивай в `list()` если нужен список.

### Подпись — данные уходят на токен

```python
signature = private_key.sign(data, mechanism=Mechanism.SHA256_RSA_PKCS)
```

Данные отправляются на аппаратное устройство, подпись вычисляется внутри,
результат возвращается. Приватный ключ никогда не покидает токен.

### SSL-верификация для самоподписанных серверов

```python
# Указать CA-сертификат (правильный способ):
requests.get(url, verify="/path/to/ca.pem")

# Отключить проверку (только для тестирования):
requests.get(url, verify=False)
```

---

## Ограничение: настоящий mTLS невозможен через requests

### Проблема

```python
# requests ожидает ФАЙЛ с приватным ключом:
requests.get(url, cert=("cert.pem", "key.pem"))

# Но приватный ключ на токене — его нельзя сохранить в файл.
# А cert="cert.pem" без ключа даст SSLError.
```

Python `ssl.SSLContext.load_cert_chain()` требует файл с ключом.
В Python нет привязки к OpenSSL `SSL_CTX_set_client_cert_engine()`.

### Варианты для настоящего mTLS

| Подход | Ключ на токене? | Сложность |
|---|---|---|
| M2Crypto + engine_pkcs11 (libp11) | Да | Высокая (SWIG, сборка) |
| pkcs11-provider (OpenSSL 3.0+) | Да | Средняя (настройка openssl.cnf) |
| Экспорт ключа в файл (если токен позволяет) | Нет | Низкая (но небезопасно) |

---

## Пути к PKCS#11 библиотекам

| ОС | Производитель | Путь |
|---|---|---|
| Linux | OpenSC | `/usr/lib/opensc-pkcs11.so` |
| macOS | OpenSC | `/Library/OpenSC/lib/opensc-pkcs11.so` |
| Windows | OpenSC | `C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll` |
| Linux | SoftHSM | `/usr/lib/softhsm/libsofthsm2.so` |
| Linux | Рутокен | `/usr/lib/librtpkcs11ecp.so` |
