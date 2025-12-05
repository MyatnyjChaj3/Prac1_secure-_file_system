# Реализация мер безопасности в Secure File Manager

## 1. Обход путей (Path Traversal)
**Описание:** Пользователь не может обращаться к файлам вне корневого каталога `ROOT_DIR`.  
**Код:**
```python
def _safe_path(self, path) -> bool:
    try:
        return os.path.commonpath([os.path.abspath(path), os.path.abspath(ROOT_DIR)]) == os.path.abspath(ROOT_DIR)
    except ValueError:
        return False
```

## 2. Небезопасная десериализация (Insecure Deserialization)

**Описание:** JSON и XML проверяются на опасные ключи, запрещающие выполнение кода.  
**Код:**

```python
DANGEROUS_PAYLOADS = {'__reduce__', '__class__', 'system', 'eval', 'exec', 'subprocess', 'os', 'import'}

def contains_dangerous_keys(self, obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in DANGEROUS_PAYLOADS or self.contains_dangerous_keys(v):
                return True
    elif isinstance(obj, list):
        return any(self.contains_dangerous_keys(i) for i in obj)
    return False

```
## 3. Атаки через ZIP-бомбы (ZIP Bomb)

**Описание:** Ограничение размера и степени сжатия архива.  
**Код:**
```python
with zipfile.ZipFile(path) as zf:
                # 1. Проверка на ZIP-бомбу (Ratio Check)
                total_size = sum(i.file_size for i in zf.infolist())
                if total_size > MAX_TOTAL_EXTRACT:
                    print(f"ZIP-бомба! Общий размер превышает {MAX_TOTAL_EXTRACT} байт.")
                    return
                
                for i in zf.infolist():
                    if i.file_size > MAX_FILE_SIZE:
                        print("Один из файлов слишком большой")
                        return
                    if i.compress_size > 0 and i.file_size / i.compress_size > MAX_ZIP_RATIO:
                        print("Обнаружена ZIP-бомба (высокая степень сжатия)!")
                        return
```
## 4. Race Conditions

**Описание:** Используется файловая блокировка при записи, перемещении, удалении.  
**Код:**

```python
@contextmanager
def _lock(self, path):
    lock_file = f"{path}.lock"
    while os.path.exists(lock_file):
        time.sleep(0.1)
    Path(lock_file).touch(exist_ok=False)
    try:
        yield
    finally:
        os.remove(lock_file)
```

## 5. Хранимые процедуры и подготовка запросов

**Описание:** Все SQL-запросы выполняются через подготовленные выражения execute(query, params).  
**Код:**
```python
self._execute("INSERT INTO Users (username, password_hash) VALUES (%s, %s)", (username, self._hash(password)))

```

## 6. Дополнительные меры безопасности

Ограничение максимального размера файлов (MAX_FILE_SIZE)
Безопасное копирование и перемещение через _safe_path и _lock
Проверка владельца перед доступом к файлу


```python
# Ограничение максимального размера файла при записи
if len(content.encode()) > MAX_FILE_SIZE:
    print(f"Ошибка: файл больше {MAX_FILE_SIZE // (1024*1024)} МБ")
    return

# Безопасное копирование и перемещение через _safe_path и _lock
src_path = Path(ROOT_DIR) / src
dst_path = Path(ROOT_DIR) / dst

if not self._safe_path(src_path) or not self._safe_path(dst_path):
    print("Попытка доступа вне песочницы — операция запрещена")
    return

with self._lock(src_path), self._lock(dst_path):
    shutil.copy2(src_path, dst_path)

# Проверка владельца перед доступом к файлу
fid, _ = self.db.get_owned_file(filename, self.user_id)
if fid is None:
    print("Ошибка: доступ запрещён — не ваш файл")
    return
```

## 7. Логирование действий пользователей

**Описание:** Все действия сохраняются в таблице Operations.  
**Код:**
```python
def log(self, user_id, op_type, file_id=None, details=""):
    self._execute("INSERT INTO Operations (user_id, operation_type, file_id, details) VALUES (%s, %s, %s, %s)", (user_id, op_type, file_id, details))

```


8. SQL Injection

**Описание:** Все пользовательские данные обрабатываются только через подготовленные выражения, исключая инъекции.

```python
# === БЕЗОПАСНЫЕ ИМЕНА ===
USER_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9_-]{3,50}$')
FILE_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9._/-]{1,255}$')

# Все SQL-запросы выполняются только через подготовленные выражения с параметрами
self._execute(
    "SELECT id FROM Users WHERE username = %s AND password_hash = %s",
    (username, self._hash(password))
)

self._execute(
    "INSERT INTO Files (filename, size, location, owner_id) VALUES (%s, %s, %s, %s)",
    (filename, size, str(path), owner_id)
)
```