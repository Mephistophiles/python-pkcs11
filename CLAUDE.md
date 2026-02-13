# Claude Agent: python-pkcs11 Knowledge Base

Справочник по библиотеке python-pkcs11 и смежным технологиям.
Используй этот файл как готовый контекст при работе с проектом.

---

## python-pkcs11 API

### Установка
```
pip install python-pkcs11
```
PyPI: `python-pkcs11` (не `pkcs11`, не `PyKCS11` — это другая библиотека).

### Иерархия объектов
```
pkcs11.lib(path)  →  Library
    .get_tokens() →  [Token, ...]
    .get_token(token_label="...")  →  Token
        .open(user_pin=str)  →  Session  (context manager)
            .get_objects({filters})  →  Iterator[Object]
                obj[Attribute.X]  →  value
```

### Загрузка библиотеки
```python
import pkcs11
lib = pkcs11.lib("/path/to/pkcs11.so")
```
- Принимает путь к нативной `.so` / `.dll` / `.dylib`
- Вызывает `C_Initialize` внутри

### Получение токена
```python
# По метке:
token = lib.get_token(token_label="My Token")

# Первый доступный:
tokens = list(lib.get_tokens())
token = tokens[0]
token.label  # str — метка токена
```

### Открытие сессии
```python
session = token.open(user_pin="1234")
# или
with token.open(user_pin="1234") as session:
    ...
```
- `user_pin`: str | bytes | PROTECTED_AUTH
- `rw=False` по умолчанию (read-only)
- `rw=True` для записи объектов на токен
- Session реализует `__enter__` / `__exit__`, вызывает `close()` при выходе

### Поиск объектов
```python
objects = list(session.get_objects({
    pkcs11.Attribute.CLASS: pkcs11.ObjectClass.CERTIFICATE,
    pkcs11.Attribute.CERTIFICATE_TYPE: pkcs11.CertificateType.X_509,
}))
```

Фильтры — dict с ключами из `pkcs11.Attribute`:

| Фильтр | Значения |
|---|---|
| `Attribute.CLASS` | `ObjectClass.CERTIFICATE`, `ObjectClass.PRIVATE_KEY`, `ObjectClass.PUBLIC_KEY`, `ObjectClass.SECRET_KEY`, `ObjectClass.DATA` |
| `Attribute.CERTIFICATE_TYPE` | `CertificateType.X_509` |
| `Attribute.ID` | `bytes` — связывает сертификат с ключом |
| `Attribute.LABEL` | `str` или `bytes` |
| `Attribute.KEY_TYPE` | `KeyType.RSA`, `KeyType.EC`, `KeyType.AES` |

### Чтение атрибутов объекта

**КРИТИЧНО: НЕ использовать `.get()` — его нет!**

```python
# ПРАВИЛЬНО:
value = obj[pkcs11.Attribute.VALUE]
cert_id = obj[pkcs11.Attribute.ID]
label = obj[pkcs11.Attribute.LABEL]

# НЕПРАВИЛЬНО (AttributeError):
value = obj.get(pkcs11.Attribute.VALUE)
```

Для опциональных атрибутов:
```python
try:
    label = obj[pkcs11.Attribute.LABEL]
except (pkcs11.exceptions.AttributeTypeInvalid, KeyError):
    label = b"<unknown>"

# LABEL может быть bytes или str — проверяй:
if isinstance(label, bytes):
    label = label.decode('utf-8', errors='replace')
```

### Подпись данных
```python
from pkcs11 import Mechanism

signature = private_key.sign(
    data,
    mechanism=Mechanism.SHA256_RSA_PKCS
)
```

Доступные механизмы подписи:
- `Mechanism.SHA256_RSA_PKCS` — RSA PKCS#1 v1.5 + SHA-256
- `Mechanism.SHA384_RSA_PKCS`
- `Mechanism.SHA512_RSA_PKCS`
- `Mechanism.RSA_PKCS_PSS` — RSA-PSS (нужны доп. параметры)
- `Mechanism.ECDSA_SHA256` — ECDSA + SHA-256
- `Mechanism.ECDSA_SHA384`

Подпись выполняется ВНУТРИ токена. Приватный ключ не извлекается.

### Шифрование / расшифровка
```python
ciphertext = public_key.encrypt(data, mechanism=Mechanism.RSA_PKCS)
plaintext = private_key.decrypt(ciphertext, mechanism=Mechanism.RSA_PKCS)
```

### Генерация ключей
```python
pub, priv = session.generate_keypair(
    pkcs11.KeyType.RSA, 2048,
    store=True,
    label="my-key",
    id=b"\x01",
)
```

### Утилиты
```python
from pkcs11.util.x509 import decode_x509_certificate
from pkcs11.util.rsa import encode_rsa_public_key
```

### Исключения
```python
import pkcs11.exceptions

pkcs11.exceptions.AttributeTypeInvalid  # атрибут не поддерживается объектом
pkcs11.exceptions.TokenNotFound         # токен не найден
pkcs11.exceptions.PinIncorrect          # неверный PIN
pkcs11.exceptions.SessionHandleInvalid  # сессия закрыта/невалидна
pkcs11.exceptions.FunctionFailed        # общая ошибка PKCS#11
```

---

## Связка с cryptography

Конвертация DER → PEM и парсинг X.509:

```python
from cryptography import x509
from cryptography.hazmat.primitives import serialization

# DER bytes с токена → объект сертификата
cert = x509.load_der_x509_certificate(cert_der)

# Полезные поля
cert.subject.rfc4514_string()       # "CN=User,O=Org"
cert.issuer.rfc4514_string()        # "CN=CA,O=Org"
cert.not_valid_before_utc           # datetime
cert.not_valid_after_utc            # datetime
cert.serial_number                  # int

# DER → PEM
pem_bytes = cert.public_bytes(serialization.Encoding.PEM)
pem_str = pem_bytes.decode()
```

---

## mTLS — ограничения Python

### Почему requests/urllib не могут делать mTLS с PKCS#11

`requests.get(url, cert=...)` ожидает:
- `cert=("cert.pem", "key.pem")` — два файла
- `cert="combined.pem"` — один файл с ключом И сертификатом

Приватный ключ должен быть **файлом на диске**. Токен его не отдаёт.

Python `ssl.SSLContext.load_cert_chain(certfile, keyfile)` вызывает OpenSSL
`SSL_CTX_use_certificate_file` + `SSL_CTX_use_PrivateKey_file`.
Нет привязки к `SSL_CTX_set_client_cert_engine()`.

### Рабочие варианты для mTLS с PKCS#11

1. **M2Crypto + libp11** — загружает OpenSSL engine_pkcs11:
   ```python
   engine = M2Crypto.Engine.load_dynamic_engine("pkcs11", "/path/to/libpkcs11.so")
   engine.ctrl_cmd_string("MODULE_PATH", "/path/to/opensc-pkcs11.so")
   cert = engine.load_certificate("pkcs11:type=cert;...")
   key = engine.load_private_key("pkcs11:type=private;...")
   ```
   Минус: M2Crypto сложно ставить (SWIG + OpenSSL dev headers).

2. **pkcs11-provider (OpenSSL 3.0+)** — настройка через openssl.cnf:
   ```ini
   [openssl_init]
   providers = provider_sect
   [provider_sect]
   pkcs11 = pkcs11_sect
   [pkcs11_sect]
   module = /path/to/pkcs11.so
   ```

3. **Системный OpenSSL с engine** — `OPENSSL_CONF=/path/to/openssl.cnf`,
   после чего `ssl` модуль Python может использовать engine.
   На практике работает нестабильно.

---

## Пути к PKCS#11 библиотекам

| ОС | Производитель | Путь |
|---|---|---|
| Linux | OpenSC | `/usr/lib/opensc-pkcs11.so` |
| macOS | OpenSC | `/Library/OpenSC/lib/opensc-pkcs11.so` |
| Windows | OpenSC | `C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll` |
| Linux | SoftHSM | `/usr/lib/softhsm/libsofthsm2.so` |
| Linux | Рутокен | `/usr/lib/librtpkcs11ecp.so` |
| Linux | Аладдин (eToken) | `/usr/lib/libeToken.so` |

---

## Типичные ошибки

| Ошибка | Причина | Решение |
|---|---|---|
| `AttributeError: 'Certificate' object has no attribute 'get'` | Используется `obj.get()` вместо `obj[attr]` | Заменить на `obj[pkcs11.Attribute.X]` + try/except |
| `SSLError: PEM lib` | `requests.get(url, cert="cert.pem")` без приватного ключа в файле | Нельзя использовать cert без ключа; для mTLS нужен M2Crypto |
| `TokenNotFound` | Токен не подключён или неверный label | Проверить USB, попробовать без `--token` |
| `PinIncorrect` | Неверный PIN | Проверить PIN, внимание: 3 неудачных попытки обычно блокируют токен |
| `AttributeTypeInvalid` | Запрошенный атрибут не поддерживается объектом | Обернуть в try/except |

---

## PyKCS11 vs python-pkcs11

Это РАЗНЫЕ библиотеки:

| | python-pkcs11 | PyKCS11 |
|---|---|---|
| PyPI | `python-pkcs11` | `PyKCS11` |
| Import | `import pkcs11` | `import PyKCS11` |
| API стиль | Pythonic (obj[attr]) | Низкоуровневый (C-like) |
| Поддержка | Активная | Ограниченная |
| Рекомендация | Для нового кода | Legacy |
