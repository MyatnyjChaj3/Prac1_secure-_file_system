import hashlib
import json
import os
import re
import shutil
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from contextlib import contextmanager
from pathlib import Path

import psycopg2

# Импорт конфигурации
from config import (DB_CONFIG, MAX_FILE_SIZE, MAX_TOTAL_EXTRACT, MAX_ZIP_RATIO,
                    ROOT_DIR)

# === БЕЗОПАСНЫЕ ИМЕНА ===
USER_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9_-]{3,50}$')
FILE_NAME_PATTERN = re.compile(r'^[a-zA-Z0-9._/-]{1,255}$')

def is_safe_username(name: str) -> bool:
    return bool(USER_NAME_PATTERN.match(name))

def is_safe_filename(name: str) -> bool:
    return bool(FILE_NAME_PATTERN.match(name))

DANGEROUS_PAYLOADS = {'__reduce__', '__class__', 'system', 'eval', 'exec', 'subprocess', 'os', 'import'}

if not os.path.exists(ROOT_DIR):
    os.makedirs(ROOT_DIR)


class DatabaseManager:
    def __init__(self):
        try:
            self.conn = psycopg2.connect(**DB_CONFIG)
            self.conn.autocommit = True
            self.create_tables()
        except psycopg2.Error as e:
            print(f"Ошибка подключения к БД: {e}")
            sys.exit(1)

    def _execute(self, query: str, params=None):
        with self.conn.cursor() as cur:
            cur.execute(query, params)

    def create_tables(self):
        self._execute('''
            CREATE TABLE IF NOT EXISTS Users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(50) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                CONSTRAINT valid_username CHECK (username ~ '^[a-zA-Z0-9_-]{3,50}$')
            );
        ''', ())

        self._execute('''
            CREATE TABLE IF NOT EXISTS Files (
                id SERIAL PRIMARY KEY,
                filename VARCHAR(255) NOT NULL,
                size INTEGER,
                location TEXT NOT NULL,
                owner_id INTEGER REFERENCES Users(id) ON DELETE CASCADE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        ''', ())

        self._execute('''
            CREATE TABLE IF NOT EXISTS Operations (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES Users(id) ON DELETE CASCADE,
                operation_type VARCHAR(50),
                file_id INTEGER REFERENCES Files(id) ON DELETE SET NULL,
                details TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        ''', ())

    def _hash(self, s: str) -> str:
        return hashlib.sha256(s.encode()).hexdigest()

    def register(self, username: str, password: str) -> bool:
        if not is_safe_username(username):
            print("Ошибка: имя пользователя — только буквы, цифры, _, - (3–50 символов)")
            return False
        if len(password) < 6:
            print("Ошибка: пароль должен быть не менее 6 символов")
            return False
        try:
            self._execute(
                "INSERT INTO Users (username, password_hash) VALUES (%s, %s)",
                (username, self._hash(password))
            )
            print("Регистрация успешна!")
            return True
        except psycopg2.IntegrityError:
            print("Ошибка: пользователь уже существует")
            return False

    def auth(self, username: str, password: str):
        if not is_safe_username(username):
            return None
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM Users WHERE username = %s AND password_hash = %s",
                (username, self._hash(password))
            )
            row = cur.fetchone()
            return row[0] if row else None

    def log(self, user_id, op_type, file_id=None, details=""):
        self._execute(
            "INSERT INTO Operations (user_id, operation_type, file_id, details) VALUES (%s, %s, %s, %s)",
            (user_id, op_type, file_id, details)
        )

    def register_file(self, filename: str, size: int, path: str, owner_id: int) -> int:
        if not is_safe_filename(filename):
            raise ValueError("Недопустимое имя файла")
        with self.conn.cursor() as cur:
            cur.execute(
                "INSERT INTO Files (filename, size, location, owner_id) VALUES (%s, %s, %s, %s) RETURNING id",
                (filename, size, path, owner_id)
            )
            return cur.fetchone()[0]

    def get_owned_file(self, filename: str, owner_id: int):
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT id, location FROM Files WHERE filename = %s AND owner_id = %s",
                (filename, owner_id)
            )
            row = cur.fetchone()
            if not row or not os.path.exists(row[1]):
                return None, None
            return row[0], row[1]

    def delete_file_record(self, file_id: int):
        self._execute("UPDATE Operations SET file_id = NULL WHERE file_id = %s", (file_id,))
        self._execute("DELETE FROM Files WHERE id = %s", (file_id,))


class SecureFileManager:
    def __init__(self, db: DatabaseManager, user_id: int, username: str):
        self.db = db
        self.user_id = user_id
        self.username = username

    def _safe_path(self, path) -> bool:
        # Защита от Path Traversal
        try:
            return os.path.commonpath([os.path.abspath(path), os.path.abspath(ROOT_DIR)]) == os.path.abspath(ROOT_DIR)
        except ValueError:
            return False

    @contextmanager
    def _lock(self, path):
        # Защита от Race Conditions
        lock_file = f"{path}.lock"
        start = time.time()
        while os.path.exists(lock_file):
            if time.time() - start > 7:
                raise TimeoutError("Файл заблокирован другим процессом")
            time.sleep(0.1)
        # Атомарное создание файла блокировки
        try:
            Path(lock_file).touch(exist_ok=False)
        except FileExistsError:
            raise TimeoutError("Файл был заблокирован в момент обращения")
            
        try:
            yield
        finally:
            if os.path.exists(lock_file):
                os.remove(lock_file)

    def ls(self):
        print(f"\nФайлы пользователя {self.username}:")
        if not os.path.exists(ROOT_DIR):
            return

        for root, dirs, files in os.walk(ROOT_DIR):
            for item in sorted(files + dirs):
                full_path = Path(root) / item

                if not self._safe_path(full_path):
                    continue

                try:
                    relative_path = full_path.relative_to(ROOT_DIR)
                    
                    size = full_path.stat().st_size if full_path.is_file() else 0
                    typ = "DIR" if full_path.is_dir() else "FILE"

                    print(f"  [{typ}] {str(relative_path):<40} {size:>10,} байт")
                except OSError:
                    pass

    def df(self):
        print("\nИнформация о дисках:")
        total, used, free = shutil.disk_usage("/")
        gb = 1024**3
        print(f"  Всего: {total//gb:,} ГБ | Занято: {used//gb:,} ГБ | Свободно: {free//gb:,} ГБ")

    def mkdir(self, name: str):
        if not is_safe_username(name):
            print("Ошибка: недопустимое имя папки")
            return
        path = Path(ROOT_DIR) / name
        if not self._safe_path(path):
            print("Ошибка: выход за пределы песочницы")
            return
        try:
            path.mkdir(exist_ok=True)
            self.db.log(self.user_id, "mkdir", details=name)
            print(f"Папка создана: {name}")
        except OSError as e:
            print(f"Ошибка системы: {e}")

    def write(self, filename: str, content: str):
        if not is_safe_filename(filename):
            print("Ошибка: имя файла может содержать только буквы, цифры, _, -, .")
            return
        path = Path(ROOT_DIR) / filename
        if not self._safe_path(path):
            print("Попытка Path Traversal — доступ запрещён!")
            return

        fid, owner_path = self.db.get_owned_file(filename, self.user_id)
        if path.exists() and fid is None:
            print("Ошибка: этот файл принадлежит другому пользователю")
            return

        if path.exists() and input(f"Перезаписать '{filename}'? (y/N): ").lower() != 'y':
            return

        if len(content.encode()) > MAX_FILE_SIZE:
            print(f"Ошибка: файл больше {MAX_FILE_SIZE//(1024*1024)} МБ")
            return

        try:
            with self._lock(path):
                path.write_text(content, encoding="utf-8")
            size = path.stat().st_size
            if fid is None:
                fid = self.db.register_file(filename, size, str(path), self.user_id)
            self.db.log(self.user_id, "write", fid)
            print(f"Файл сохранён: {filename} ({size:,} байт)")
        except Exception as e:
            print(f"Ошибка записи: {e}")


    def cat(self, filename: str):
        fid, path = self.db.get_owned_file(filename, self.user_id)
        if not fid:
            print("Файл не найден или принадлежит другому пользователю")
            return
        if filename.endswith(('.xml', '.json')):
            print("Небезопасно выводить XML/JSON через cat. Используйте json_read или xml_read.")
            return
        try:
            print(Path(path).read_text(encoding="utf-8"))
            self.db.log(self.user_id, "read", fid)
        except Exception:
            print("Файл бинарный или повреждён")

    def rm(self, filename: str):
        fid, path = self.db.get_owned_file(filename, self.user_id)
        if not fid:
            print("Файл не найден или вы не владелец")
            return
        if input(f"Удалить '{filename}' навсегда? (y/N): ").lower() != 'y':
            return
        try:
            with self._lock(path):
                os.remove(path)
            
            self.db.log(self.user_id, "delete", fid, details=filename) 
            
            self.db.delete_file_record(fid) 
            
            print("Файл удалён")
        except Exception as e:
            print(f"Ошибка: {e}")

    def copy(self, src: str, dst: str):
        src_path = Path(ROOT_DIR) / src
        dst_path = Path(ROOT_DIR) / dst

        if not src_path.exists():
            print(f"Файл/каталог {src} не найден")
            return
        fid, _ = self.db.get_owned_file(src, self.user_id)
        if fid is None:
            print("Ошибка: нельзя копировать чужой файл")
            return

        if not self._safe_path(src_path) or not self._safe_path(dst_path):
            print("Попытка доступа вне песочницы — операция запрещена")
            return

        try:
            if src_path.is_file():
                with self._lock(src_path), self._lock(dst_path):
                    shutil.copy2(src_path, dst_path)
            else:
                with self._lock(src_path):
                    shutil.copytree(src_path, dst_path, dirs_exist_ok=True)
            self.db.log(self.user_id, "copy", details=f"{src} -> {dst}")
            print(f"Скопировано: {src} -> {dst}")
        except Exception as e:
            print(f"Ошибка копирования: {e}")


    def move(self, src: str, dst: str):
        src_path = Path(ROOT_DIR) / src
        dst_path = Path(ROOT_DIR) / dst
        if not src_path.exists():
            print(f"Файл/каталог {src} не найден")
            return
        fid, _ = self.db.get_owned_file(src, self.user_id)
        if fid is None:
            print("Ошибка: нельзя перемещать чужой файл")
            return
        if not self._safe_path(src_path) or not self._safe_path(dst_path):
            print("Попытка доступа вне песочницы — операция запрещена")
            return
        try:
            with self._lock(src_path), self._lock(dst_path):
                target_is_dir = dst_path.exists() and dst_path.is_dir()
                shutil.move(src_path, dst_path)
                if target_is_dir:
                    new_path = dst_path / src_path.name
                else:
                    new_path = dst_path
            new_filename = str(new_path.relative_to(ROOT_DIR))
            self.db._execute(
                "UPDATE Files SET location = %s, filename = %s WHERE id = %s",
                (str(new_path), new_filename, fid)
            )
            self.db.log(self.user_id, "move", details=f"{src} -> {dst}")
            print(f"Перемещено: {src} -> {dst}")
        except Exception as e:
            print(f"Ошибка перемещения: {e}")



    def json_write(self, filename: str, data: dict):
        if not filename.endswith('.json'):
            filename += '.json'
        self.write(filename, json.dumps(data, ensure_ascii=False, indent=2))
        self.db.log(self.user_id, "json_write", details=filename)

    def contains_dangerous_keys(self, obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in DANGEROUS_PAYLOADS:
                    return True
                if self.contains_dangerous_keys(v):
                    return True
        elif isinstance(obj, list):
            return any(self.contains_dangerous_keys(i) for i in obj)
        return False
    def json_read(self, filename: str):
        if not filename.endswith('.json'):
            filename += '.json'
        fid, path = self.db.get_owned_file(filename, self.user_id)
        if not fid:
            print("JSON-файл не найден")
            return
        try:
            text = Path(path).read_text(encoding="utf-8")
            # Защита от Insecure Deserialization
            
            data = json.loads(text)

            if self.contains_dangerous_keys(data):
                print("Обнаружен опасный JSON — загрузка запрещена!")
                return
            print("JSON успешно и безопасно загружен:")
            print(json.dumps(data, ensure_ascii=False, indent=2))
            self.db.log(self.user_id, "json_read", fid)
        except Exception as e:
            print(f"Ошибка чтения JSON: {e}")

    def xml_write(self, filename: str, root_tag: str, data: dict):
        if not filename.endswith('.xml'):
            filename += '.xml'
        path = Path(ROOT_DIR) / filename
        if not self._safe_path(path):
            print("Ошибка пути")
            return
        root = ET.Element(root_tag)
        def build(el, d):
            for k, v in d.items():
                child = ET.SubElement(el, k)
                if isinstance(v, dict):
                    build(child, v)
                else:
                    child.text = str(v)
        build(root, data)
        try:
            with self._lock(path):
                tree = ET.ElementTree(root)
                tree.write(path, encoding="utf-8", xml_declaration=True)
            fid = self.db.register_file(filename, path.stat().st_size, str(path), self.user_id)
            self.db.log(self.user_id, "xml_write", fid)
            print(f"XML сохранён: {filename}")
        except Exception as e:
            print(f"Ошибка: {e}")

    def zip_create(self, zip_name: str, files: list):
        if not zip_name.endswith('.zip'):
            zip_name += '.zip'
        path = Path(ROOT_DIR) / zip_name
        if not self._safe_path(path):
            print("Недопустимое имя архива")
            return
        try:
            with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as zf:
                for f in files:
                    full_path = Path(ROOT_DIR) / f
                    if full_path.is_file() and self._safe_path(full_path):
                        fid, _ = self.db.get_owned_file(f, self.user_id)
                        if fid: 
                            zf.write(full_path, f)
                        else:
                            print(f"Пропуск {f}: не ваш файл")
                    else:
                        print(f"Пропуск {f}: файл не найден")
            
            if path.exists():
                self.db.register_file(zip_name, path.stat().st_size, str(path), self.user_id)
                self.db.log(self.user_id, "zip_create", details=zip_name)
                print(f"Архив создан: {zip_name}")
        except Exception as e:
            print(f"Ошибка: {e}")
    def xml_read(self, filename: str):
        if not filename.endswith('.xml'):
            filename += '.xml'

        fid, path = self.db.get_owned_file(filename, self.user_id)
        if not fid:
            print("XML-файл не найден или не ваш")
            return

        try:
            text = Path(path).read_text(encoding="utf-8")

            if "<!DOCTYPE" in text or "<!ENTITY" in text:
                print("Опасный XML: обнаружен DOCTYPE/ENTITY (XXE атакa). Загрузка запрещена!")
                return
            parser = ET.XMLParser()
            parser.entity = {}         
            parser.parser.UseForeignDTD(False)

            root = ET.fromstring(text, parser=parser)

            print("XML успешно и безопасно загружен.")
            print(ET.tostring(root, encoding="unicode"))

            self.db.log(self.user_id, "xml_read", fid)

        except Exception as e:
            print(f"Ошибка чтения XML: {e}")


    def zip_extract(self, zip_name: str):
        fid, path = self.db.get_owned_file(zip_name, self.user_id)
        if not fid:
            print("Архив не найден или не принадлежит вам")
            return
        
        extract_dir = Path(ROOT_DIR) / f"extracted_{zip_name}"
        if not self._safe_path(extract_dir):
             print("Ошибка безопасного пути для распаковки")
             return

        try:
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

                # 2. Безопасная распаковка (Zip Slip Prevention)
                extract_dir.mkdir(exist_ok=True)
                
                for member in zf.infolist():
                    target_path = extract_dir / member.filename
                    
                    # ПРОВЕРКА: не пытается ли архив распаковать файл вне extract_dir (../../)
                    if not self._safe_path(target_path):
                        print(f"Пропуск опасного файла в архиве: {member.filename}")
                        continue
                    
                    # Если путь безопасен, распаковываем вручную
                    if member.is_dir():
                        target_path.mkdir(parents=True, exist_ok=True)
                    else:
                        target_path.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(member) as source, open(target_path, "wb") as target:
                            shutil.copyfileobj(source, target)

                print(f"Распаковано в: {extract_dir.name}/")
                self.db.log(self.user_id, "zip_extract", fid)

        except Exception as e:
            print(f"Ошибка архива: {e}")


def main():
    db = DatabaseManager()

    while True:
        commands_help = {
            "ls": "Показать файлы и папки пользователя",
            "df": "Показать информацию о дисках",
            "write": "Создать или перезаписать файл",
            "cat": "Просмотреть содержимое файла",
            "rm": "Удалить файл",
            "mkdir": "Создать папку",
            "json_write": "Записать JSON-файл",
            "json_read": "Прочитать JSON-файл безопасно",
            "xml": "Создать XML-файл",
            "xml_read": "Прочитать XML-файл безопасно",
            "zip_make": "Создать ZIP-архив из файлов",
            "zip_ext": "Распаковать ZIP-архив",
            "copy": "Скопировать файл или папку",
            "move": "Переместить файл или папку",
            "help": "Показать список доступных команд",
            "exit": "Выйти из программы"
        }
        username = input("Логин: ").strip()
        if is_safe_username(username):
            break
        print("Ошибка: недопустимые символы в логине!")

    password = input("Пароль: ").strip()

    user_id = db.auth(username, password)
    if not user_id:
        print("Регистрация нового пользователя...")
        if not db.register(username, password):
            print("Не удалось зарегистрироваться")
            return
        user_id = db.auth(username, password)

    fm = SecureFileManager(db, user_id, username)
    print(f"Добро пожаловать, {username}!")

    while True:
        print("\n" + "="*60)
        cmd = input("Команда (помощь - help): ").strip().lower()

        if cmd == "exit":
            print("До встречи!")
            break
        elif cmd == "ls": fm.ls()
        elif cmd == "df": fm.df()
        elif cmd == "mkdir":
            n = input("Имя папки: ").strip()
            if not n:
                print("Имя папки не может быть пустым!")
                continue
            fm.mkdir(n)
        elif cmd == "help":
            print("\nДоступные команды:")
            for c, desc in commands_help.items():
                print(f"  {c:<10} - {desc}")
        elif cmd == "write":
            fn = input("Имя файла: ").strip()
            if not fn:
                print("Имя файла не может быть пустым!")
                continue

            print("Текст (пустая строка — конец):")
            lines = []
            while (line := input()) != "":
                lines.append(line)
            fm.write(fn, "\n".join(lines))
        elif cmd == "cat":
            fn = input("Файл: ").strip()
            if not fn:
                print("Имя файла не может быть пустым!")
                continue
            fm.cat(fn)
        elif cmd == "rm":
            fn = input("Файл для удаления: ").strip()
            if not fn:
                print("Имя файла не может быть пустым!")
                continue
            fm.rm(fn)
        elif cmd == "json_write":
            fn = input("Имя файла (без .json): ").strip()
            if not fn:
                print("Имя файла не может быть пустым!")
                continue

            print("Введите JSON (пустая строка — конец):")
            lines = []
            while (line := input()) != "":
                lines.append(line)
            try:
                data = json.loads("\n".join(lines))
                fm.json_write(fn, data)
            except Exception:
                print("Некорректный JSON!")
        elif cmd == "xml_read":
            fn = input("Имя файла (без .xml): ").strip()
            if not fn:
                print("Имя файла не может быть пустым!")
                continue
            fm.xml_read(fn)


        elif cmd == "copy":
            src = input("Источник (файл или папка): ").strip()
            if not src:
                print("Источник не может быть пустым!")
                continue

            dst = input("Куда копировать: ").strip()
            if not dst:
                print("Путь назначения не может быть пустым!")
                continue

            if os.path.abspath(Path(ROOT_DIR)/src) == os.path.abspath(Path(ROOT_DIR)/dst):
                print("Нельзя копировать объект в самого себя!")
                continue

            fm.copy(src, dst)


        elif cmd == "move":
            src = input("Источник (файл или папка): ").strip()
            if not src:
                print("Источник не может быть пустым!")
                continue

            dst = input("Куда переместить: ").strip()
            if not dst:
                print("Путь назначения не может быть пустым!")
                continue

            if os.path.abspath(Path(ROOT_DIR)/src) == os.path.abspath(Path(ROOT_DIR)/dst):
                print("Нельзя перемещать объект в самого себя!")
                continue

            fm.move(src, dst)

        elif cmd == "json_read":
            fn = input("Имя файла (без .json): ").strip()
            if not fn:
                print("Имя файла не может быть пустым!")
                continue
            fm.json_read(fn)

        elif cmd == "xml":
            fn = input("Имя файла (без .xml): ")
            fm.xml_write(fn, "root", {"safe": "true"})
        elif cmd == "zip_make":
            name = input("Имя архива (без .zip): ").strip()
            if not name:
                print("Имя архива не может быть пустым!")
                continue
            files = input("Файлы через пробел: ").strip().split()
            if not files:
                print("Список файлов пуст!")
                continue
            fm.zip_create(name, files)

        elif cmd == "zip_ext":
            name = input("Архив для распаковки: ").strip()
            if not name:
                print("Имя архива не может быть пустым!")
                continue
            fm.zip_extract(name)

        else:
            print("Неизвестная команда")


if __name__ == "__main__":
    main()