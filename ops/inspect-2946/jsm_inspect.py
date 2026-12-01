#!/usr/bin/env python3
"""#2946 «Посмотреть сервер»: осмотрщик живого сервера ТОЛЬКО НА ЧТЕНИЕ.

Запускается на сервере от отдельного пользователя jsm-inspect (не root) через forced command в его authorized_keys:
другой команды этот ключ выполнить не может. Сам ничего не пишет на сайт, в БД и в настройки; не открывает сеть,
не вызывает shell. Единственная запись — во временную папку (примерка патча, всегда удаляется), журнал одноразовых
номеров подписи и строка журнала без содержимого файлов.

Модель угроз (после ревью A/B/A2/B2/A3/B3/A4/B4 PR #2948): никаких произвольных вопросов к серверной части. Маскировать секреты
в тексте надёжно нельзя, поэтому:
- ВИТРИНА — только верхние папки src/, public/, dist/ (белый список для всех операций, ревью B6).
- ТЕКСТ (lines, grep, count, grep_files, bundle_ctx) — только витрина: front:src, front:public, собранный front:dist
  БЕЗ серверной сборки (dist/server.js и др. — список из config/serverOnlyFiles.js сайта): только то, что уходит в браузер.
- СЕРВЕРНАЯ ЧАСТЬ (back:) — только суммы/наличие (sha, ls файла, sha_check) и примерка патча; не конфиги. Какие файлы и с
  какими суммами сравнивать, проверяет кнопка на стороне GitHub по main: белый список путей (файлы носителей
  docs/releases/*.patch и docs/releases/server-inspect-allowlist.txt), ожидаемая сумма sha_check — только сумма файла из
  main, патч — только docs/releases/*.patch из main. Ключ SSH есть только у кнопки, поэтому запрос иначе не дойдёт.

Вход: SSH_ORIGINAL_COMMAND «inspect issue=N request=<sha256> patch=<sha256|-> expires=… nonce=… approval=…»,
в stdin — две строки base64: запрос (JSON) и патч (пусто, если нет). Подпись — HMAC тем же замком, что у кнопки
выкладки (approval.py: срок, один раз), но ключом K_inspect = HMAC(ключ выпуска, "jsm-inspect-key-v1") и своей строкой
«jsm-inspect-v1|…». Подпись выкладки к осмотру не подходит и наоборот. Описание — docs/releases/SERVER_INSPECT.md.
Только стандартная библиотека Python 3.8+.
"""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import time

import jsm_patch as patching  # примерка патча во временной копии (рядом: /usr/local/lib/jsm-inspect или infra/inspect)

VERSION = 'jsm-inspect-v1'
KEY_LABEL = b'jsm-inspect-key-v1'
CONFIG_PATH = '/etc/jsm-inspect/config.json'

MAX_REQUEST_BYTES = 8192
MAX_PATCH_BYTES = 2_000_000
MAX_OPS = 20
MAX_PATHS = 20            # путей во всём запросе
MAX_OUT_LINES = 200       # строк ответа на операцию
MAX_OUTPUT = 40_000       # байт всего ответа
MAX_LINE = 300            # символов строки в ответе
MAX_TEXT = 80             # длина искомого слова
MAX_HASH_FILE = 50 * 1024 * 1024
MAX_TEXT_FILE = 5 * 1024 * 1024
MAX_BUNDLE_FILE = 20 * 1024 * 1024
MAX_WALK_FILES = 5000
MAX_WALK_SECONDS = 30
MAX_WALK_FILE = 2 * 1024 * 1024
MAX_CTX = 200
MAX_CTX_HITS = 20
MAX_SHA_CHECKS = 5

COMMAND = re.compile(r'inspect issue=(?P<issue>[0-9]{1,7}) request=(?P<request>[0-9a-f]{64}) '
                     r'patch=(?P<patch>[0-9a-f]{64}|-) expires=(?P<expires>[0-9]{10}) '
                     r'nonce=(?P<nonce>[0-9a-f]{32}) approval=(?P<approval>[0-9a-f]{64})')
COMPONENT = re.compile(r'[A-Za-z0-9_.@+\-]+')  # «.» и «..» отдельно запрещены в split_path
ROOTS = ('back', 'front')
FRONT_TEXT_DIRS = ('src', 'public', 'dist')   # где витрина отдаёт текст
# БЕЛЫЙ список верхних папок витрины для ВСЕХ операций (ревью B6: dist.prev-<метка> от кнопки выкладки, build*, config,
# node_modules, скрытые и неизвестные — отказ, а не «чёрный список» по именам)
FRONT_TOP = FRONT_TEXT_DIRS
BUNDLE_DIRS = ('dist',)                        # сайт отдаёт браузеру только dist (config/server.js: express.static('dist'))
BUILD_NAMES = ('dist', 'build')                # где может лежать серверная сборка (в том числе старые копии вложенно)
# Серверная сборка витрины лежит в той же dist (server.js с вписанными значениями .env и т. п.). Какие файлы только для
# сервера, сайт сам определяет в config/serverOnlyFiles.js (SEC-SSR-01, #669: на них он отвечает 404). Осмотрщик читает
# список ИЗ ЭТОГО ЖЕ ФАЙЛА на сервере (кнопка — из main), а не держит копию; не прочитался — из dist ничего (ревью A4).
SERVER_ONLY_SOURCE = ['config', 'serverOnlyFiles.js']
SERVER_ONLY_BLOCK = re.compile(r'var SERVER_ONLY = \[(.*?)\];', re.S)
# одна строка — ровно один шаблон /…/ и запятая; внутри [ ] косая черта допустима, иначе только \/. Всё прочее
# (два шаблона в строке, комментарий, флаги, другая конструкция) — формат не распознан, из dist ничего (ревью A5-Н2)
JS_REGEX = re.compile(r'^\s*/((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+)/,?\s*$')
# самопроверка разбора: эти пути сайт обязан считать серверными, а этот — нет
SERVER_ONLY_MUST = ('server.js', '1.server.js', 'server.js.map', 'scripts/modern/loadable-scripts.json')
SERVER_ONLY_MUST_NOT = ('main.js', 'scripts/modern/main.js', 'llms.txt')
# серверная часть: только код (не конфиги и не данные)
BACK_CODE_EXT = ('.php', '.js', '.css', '.twig', '.html', '.htm', '.svg', '.txt', '.md')
BACK_CONFIG_DIRS = {'config', 'configs', 'conf', 'settings', 'environments', 'environment', 'secrets', 'credentials',
                    'certs', 'certificates', 'keys', 'ssl', 'private'}
BACK_CONFIG_NAME = re.compile(r'(?i)(^params|^db|^main|^bootstrap|config|settings|credential|^\.)')
KEY_BLOCK = re.compile(r'-----BEGIN')
SKIP_WALK = {'vendor', 'node_modules', 'runtime', '.git', 'dist.prev', 'logs', 'log', 'uploads'}
SKIP_WALK_PREFIXES = ('dist.prev',)  # старые сборки dist.prev-<метка> (ревью A7-N3)


def skip_walk(name):
    return name in SKIP_WALK or name.startswith(SKIP_WALK_PREFIXES)
DENY_EXACT = {'runtime', 'logs', 'log', 'uploads', '.git', '.ssh', '.gnupg', '.htpasswd', 'sessions', 'session',
              'id_rsa', 'id_ed25519', 'id_ecdsa', 'credentials', 'credentials.json', 'secrets', 'secrets.json',
              'auth.json', '.npmrc', '.pgpass', '.my.cnf', '.netrc', '.bash_history', '.mysql_history'}
DENY_PREFIX = ('.env', 'backup', 'params-local', 'dist.failed')
DENY_SUFFIX = ('.key', '.pem', '.p12', '.pfx', '.jks', '.keystore', '-local.php', '.gz', '.zip', '.tar', '.tgz',
               '.bz2', '.xz', '.7z', '.rar', '.bak', '.swp', '.log')
DENY_CONTAINS = ('.sql', 'cookie', 'dump', 'secret', 'backup')
NOATIME = getattr(os, 'O_NOATIME', 0)
OPS = {
    'sha': {'op', 'paths'},
    'ls': {'op', 'paths'},
    'sha_check': {'op', 'path', 'sha256'},
    'patch_try': {'op', 'root', 'paths'},
    'grep': {'op', 'path', 'text', 'count'},
    'lines': {'op', 'path', 'from', 'to'},
    'grep_files': {'op', 'under', 'text'},
    'bundle_ctx': {'op', 'path', 'text', 'ctx'},
}
TEXT_OPS = {'grep', 'lines', 'grep_files', 'bundle_ctx'}
OPTIONAL = {'grep': {'count'}, 'bundle_ctx': {'ctx'}}


class Refuse(Exception):
    """Отказ всего запроса: ничего не прочитано или прочитанное не выводится."""


# ---------------------------------------------------------------- подпись (замок)

def derive_key(release_key_hex):
    """K_inspect из ключа выпуска. Односторонне: по K_inspect ключ выпуска не восстановить (HMAC-SHA256 — PRF)."""
    if not re.fullmatch(r'[0-9a-f]{64}', release_key_hex or ''):
        raise ValueError('ключ выпуска: ожидается 64 шестнадцатеричных символа')
    return hmac.new(bytes.fromhex(release_key_hex), KEY_LABEL, hashlib.sha256).hexdigest()


def message(issue, request_sha, patch_sha, expires, nonce):
    return f'{VERSION}|{issue}|{request_sha}|{patch_sha}|{expires}|{nonce}'.encode('ascii')


def signature(key_hex, issue, request_sha, patch_sha, expires, nonce):
    return hmac.new(bytes.fromhex(key_hex), message(issue, request_sha, patch_sha, expires, nonce), hashlib.sha256).hexdigest()


def verify(config, args, now, approval_module):
    """Проверка подписи и одноразового номера — общим кодом approval.py (срок ≤ 20 мин, журнал номеров с блокировкой)."""
    ap = approval_module
    key = ap.read_key(config['key_file'])
    expires = int(args['expires'])
    if now > expires:
        raise Refuse('разрешение просрочено')
    if expires - now > ap.MAX_TTL + ap.CLOCK_SKEW:
        raise Refuse('срок разрешения длиннее 20 минут')
    expected = signature(key, args['issue'], args['request'], args['patch'], args['expires'], args['nonce'])
    if not hmac.compare_digest(expected, args['approval']):
        raise Refuse('подпись не подходит (не тот запрос, патч, задача или ключ)')
    import fcntl  # noqa: PLC0415 — только Linux, нужен лишь на сервере и в тестах
    state = config['state_file']
    lock_fd = os.open(state + '.lock', os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(lock_fd, 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        used = {n: u for n, u in ap._read_used(state).items() if u >= now - ap.CLOCK_SKEW}  # noqa: SLF001
        if args['nonce'] in used:
            raise Refuse('разрешение уже использовано')
        used[args['nonce']] = expires
        ap._write_used(state, used)  # noqa: SLF001


# ---------------------------------------------------------------- проверка запроса

def denied_name(name):
    low = name.lower()
    return (low in DENY_EXACT or low.startswith(DENY_PREFIX) or low.endswith(DENY_SUFFIX)
            or any(part in low for part in DENY_CONTAINS))


def split_path(value, roots=ROOTS):
    """«back:api/x.php» → ('back', ['api', 'x.php']). Любое отклонение — отказ всего запроса."""
    if not isinstance(value, str) or len(value) > 300 or ':' not in value:
        raise Refuse('путь — строка «back:…» или «front:…» не длиннее 300 символов')
    root, rel = value.split(':', 1)
    if root not in roots:
        raise Refuse(f'корень пути только {"/".join(roots)}')
    parts = rel.split('/')
    if rel == '' or any(p in ('', '.', '..') or not COMPONENT.fullmatch(p) for p in parts):
        raise Refuse('путь: только буквы, цифры, _ . @ + - и «/», без «.», «..», пустых частей и «/» в начале')
    for part in parts:
        if denied_name(part):
            raise Refuse(f'запрещённый путь (секреты, логи, загрузки, копии): {value}')
    return root, parts


def back_code(parts):
    """Файл серверной части, о котором можно спрашивать: код, не конфиг (иначе отказ всего запроса)."""
    low = [p.lower() for p in parts]
    if any(p in BACK_CONFIG_DIRS for p in low[:-1]) or BACK_CONFIG_NAME.search(low[-1]) or not low[-1].endswith(BACK_CODE_EXT):
        raise Refuse('серверная часть: только файлы кода, не конфиги — ' + '/'.join(parts))


def front_text(parts, dirs=FRONT_TEXT_DIRS):
    if not parts or parts[0] not in dirs:
        raise Refuse('витрина: только front:' + '|'.join(dirs) + '/… (текст выдаётся только для витрины)')


def server_only_patterns(source):
    """Регулярные выражения SERVER_ONLY из текста serverOnlyFiles.js; None — не разобрался (тогда отказ, не догадка)."""
    if not isinstance(source, str):
        return None
    block = SERVER_ONLY_BLOCK.search(source)
    if not block:
        return None
    patterns = []
    for line in block.group(1).splitlines():
        if not line.strip():
            continue
        match = JS_REGEX.match(line)
        if not match:
            return None
        try:
            patterns.append(re.compile(match.group(1)))
        except re.error:
            return None
    if (not patterns or not all(any(p.search(x) for p in patterns) for x in SERVER_ONLY_MUST)
            or any(p.search(x) for p in patterns for x in SERVER_ONLY_MUST_NOT)):
        return None
    return patterns


def server_only_reason(patterns, parts):
    """Почему файл витрины не выдаётся (серверная сборка) или None. parts — путь от корня витрины. Проверяется путь
    от КАЖДОЙ папки dist/build на любой глубине (старая копия сборки build/dist/server.js — тоже серверная, ревью A5)."""
    starts = [i for i, part in enumerate(parts) if part.lower() in BUILD_NAMES]
    if not starts:
        return None
    if patterns is None:
        return 'список серверных файлов витрины (config/serverOnlyFiles.js) не прочитан — из dist ничего не выдаётся'
    for start in starts:
        inside = '/'.join(parts[start + 1:]).lower()
        if inside and any(p.search(inside) for p in patterns):
            return 'серверный файл витрины (config/serverOnlyFiles.js) — браузеру не отдаётся, не выдаётся и здесь'
    return None


def check_text(value):
    if not isinstance(value, str) or not 2 <= len(value) <= MAX_TEXT or not value.isprintable():
        raise Refuse(f'искомое слово — печатная строка 2–{MAX_TEXT} символов (простой текст, не шаблон)')
    return value


def strict_json(raw):
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise Refuse('в запросе повторяется ключ')
        return dict(items)
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(Refuse('NaN/Infinity не допускаются')))
    except Refuse:
        raise
    except (ValueError, UnicodeDecodeError):
        raise Refuse('запрос — не JSON') from None


def parse_path(value, op_name):
    """Путь операции по правилам корня: back — только код (не для текста), front — текст только в src/public/dist."""
    root, parts = split_path(value)
    if root == 'back':
        if op_name in TEXT_OPS:
            raise Refuse(f'{op_name}: текст серверной части не выдаётся — только sha, ls файла, sha_check, patch_try')
        back_code(parts)
    else:
        front_text(parts, FRONT_TOP)  # любая операция — только src/, public/, dist/ (точное имя)
        if any(part.startswith('.') for part in parts):  # .htaccess, .env и т. п. сайт не отдаёт (ревью B7-Н1)
            raise Refuse('витрина: файлы и папки с точкой в начале имени не выдаются')
        if op_name in TEXT_OPS:
            front_text(parts, BUNDLE_DIRS if op_name == 'bundle_ctx' else FRONT_TEXT_DIRS)
    return root, parts


def validate_request(raw, has_patch):
    """Закрытая схема запроса. Возвращает список операций с разобранными путями."""
    if len(raw) > MAX_REQUEST_BYTES:
        raise Refuse(f'запрос больше {MAX_REQUEST_BYTES} байт')
    data = strict_json(raw)
    if not isinstance(data, dict) or set(data) != {'v', 'ops'} or data['v'] != 1:
        raise Refuse('запрос: {"v": 1, "ops": [...]}')
    ops = data['ops']
    if not isinstance(ops, list) or not 1 <= len(ops) <= MAX_OPS:
        raise Refuse(f'операций от 1 до {MAX_OPS}')
    total_paths, patch_ops, sha_checks, parsed = 0, 0, 0, []
    for item in ops:
        if not isinstance(item, dict) or item.get('op') not in OPS:
            raise Refuse('неизвестная операция: разрешены ' + ', '.join(sorted(OPS)))
        name = item['op']
        allowed, optional = OPS[name], OPTIONAL.get(name, set())
        if not set(item) <= allowed or not (allowed - optional) <= set(item):
            raise Refuse(f'{name}: поля только {", ".join(sorted(allowed))}')
        op = {'op': name}
        if name in ('sha', 'ls'):
            if not isinstance(item['paths'], list) or not item['paths']:
                raise Refuse(f'{name}: paths — непустой список')
            op['paths'] = [(p, parse_path(p, name)) for p in item['paths']]
            total_paths += len(op['paths'])
        elif name == 'patch_try':
            if not isinstance(item['root'], str) or item['root'] not in ROOTS or not isinstance(item['paths'], list) \
                    or not item['paths'] or not all(isinstance(p, str) for p in item['paths']):
                raise Refuse('patch_try: root back|front и непустой paths из строк')
            op['root'] = item['root']
            op['paths'] = [(p, parse_path(f"{item['root']}:{p}", name)) for p in item['paths']]
            total_paths += len(op['paths'])
            patch_ops += 1
        elif name == 'grep_files':
            op['under'] = (item['under'], parse_path(item['under'], name))
            if op['under'][1][0] != 'front':
                raise Refuse('grep_files: только витрина')
            op['text'] = check_text(item['text'])
            total_paths += 1
        else:
            op['path'] = (item['path'], parse_path(item['path'], name))
            total_paths += 1
            if name in ('grep', 'bundle_ctx'):
                op['text'] = check_text(item['text'])
            if name == 'grep':
                if not isinstance(item.get('count', False), bool):
                    raise Refuse('grep: count — true/false')
                op['count'] = item.get('count', False)
            if name == 'sha_check':
                if not isinstance(item['sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', item['sha256']):
                    raise Refuse('sha_check: sha256 — 64 строчных шестнадцатеричных символа')
                op['sha256'] = item['sha256']
                sha_checks += 1
            if name == 'lines':
                a, b = item['from'], item['to']
                if not all(type(x) is int for x in (a, b)) or not 1 <= a <= b or b - a >= MAX_OUT_LINES:
                    raise Refuse(f'lines: from ≤ to, целые от 1, не больше {MAX_OUT_LINES} строк')
                op['from'], op['to'] = a, b
            if name == 'bundle_ctx':
                ctx = item.get('ctx', 80)
                if type(ctx) is not int or not 0 <= ctx <= MAX_CTX or not op['path'][1][1][-1].endswith('.js'):
                    raise Refuse(f'bundle_ctx: собранный .js, ctx 0–{MAX_CTX}')
                op['ctx'] = ctx
        parsed.append(op)
    if sha_checks > MAX_SHA_CHECKS:
        raise Refuse(f'sha_check — не больше {MAX_SHA_CHECKS} в запросе')
    if total_paths > MAX_PATHS:
        raise Refuse(f'путей в запросе больше {MAX_PATHS}')
    if patch_ops > 1 or bool(patch_ops) != has_patch:
        raise Refuse('патч передаётся тогда и только тогда, когда в запросе одна операция patch_try')
    return parsed


# ---------------------------------------------------------------- безопасное чтение

def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


class Tree:
    """Корни сайта. Каждая часть пути открывается от дескриптора родителя с O_NOFOLLOW: ссылки не проходятся."""

    def __init__(self, roots):
        self.roots = roots

    def _walk(self, root, parts):
        fds = [os.open(self.roots[root], os.O_RDONLY | os.O_DIRECTORY)]
        try:
            for part in parts:
                fds.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        except BaseException:
            for fd in fds:
                os.close(fd)
            raise
        return fds

    def directory(self, root, parts):
        fds = self._walk(root, parts)
        for fd in fds[:-1]:
            os.close(fd)
        return fds[-1]

    def server_only(self, root, parts):
        """Причина отказа для серверного файла витрины (из живого config/serverOnlyFiles.js) или None."""
        if root != 'front' or not any(part.lower() in BUILD_NAMES for part in parts):
            return None
        if not hasattr(self, '_server_only'):
            data = self._read('front', SERVER_ONLY_SOURCE, 1 << 20)
            self._server_only = server_only_patterns(data.decode('utf-8', 'replace') if isinstance(data, bytes) else None)
        return server_only_reason(self._server_only, parts)

    def lstat(self, root, parts):
        fd = self.directory(root, parts[:-1])
        try:
            return os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        finally:
            os.close(fd)

    def read(self, root, parts, limit):
        """ЕДИНСТВЕННАЯ точка чтения для всех операций: сначала правило «серверная сборка витрины не выдаётся»
        (ревью B5: patch_try её обходил), потом безопасное чтение."""
        if root == 'front' and (not parts or parts[0] not in FRONT_TOP or any(p.startswith('.') for p in parts)):
            return 'витрина: только src/, public/, dist/, без имён с точкой в начале'
        return self.server_only(root, parts) or self._read(root, parts, limit)

    def _read(self, root, parts, limit):
        """Байты обычного файла с одной жёсткой ссылкой; файл не менялся во время чтения. Иначе — причина (str)."""
        try:
            parent = self.directory(root, parts[:-1])
        except FileNotFoundError:
            return 'нет такого пути'
        except NotADirectoryError:
            return 'символическая ссылка или не каталог в пути'
        except OSError as error:
            return 'символическая ссылка в пути' if error.errno == 40 else 'нет доступа'
        fd = None
        try:
            try:
                before = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return 'нет такого файла'
            if stat.S_ISLNK(before.st_mode):
                return 'символическая ссылка — не читается'
            if not stat.S_ISREG(before.st_mode):
                return 'не обычный файл'
            if before.st_nlink != 1:
                return 'у файла несколько жёстких ссылок — не читается'
            if before.st_size > limit:
                return f'файл больше {limit} байт'
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            try:
                fd = os.open(parts[-1], flags | NOATIME, dir_fd=parent)
            except PermissionError:
                if not NOATIME:
                    return 'нет доступа'
                try:  # O_NOATIME разрешён только владельцу файла; без него меняется лишь время доступа
                    fd = os.open(parts[-1], flags, dir_fd=parent)
                except PermissionError:
                    return 'нет доступа'
            opened = os.fstat(fd)
            if identity(before) != identity(opened):
                return 'файл меняется — повторите позже'
            chunks, total = [], 0
            while True:
                data = os.read(fd, min(65536, limit + 1 - total))
                if not data:
                    break
                total += len(data)
                if total > limit:
                    return f'файл больше {limit} байт'
                chunks.append(data)
            after = os.fstat(fd)
            if identity(after) != identity(opened) or total != after.st_size:
                return 'файл меняется — повторите позже'
            return b''.join(chunks)
        except OSError:
            return 'нет доступа'
        finally:
            if fd is not None:
                os.close(fd)
            os.close(parent)


# ---------------------------------------------------------------- операции

def text_lines(data):
    return data.decode('utf-8', 'replace').split('\n')


def clip(text):
    return text[:MAX_LINE] + ('…' if len(text) > MAX_LINE else '')


def op_sha(tree, op, _patch, _config):
    rows = []
    for raw, (root, parts) in op['paths']:
        data = tree.read(root, parts, MAX_HASH_FILE)
        if isinstance(data, str):
            rows.append({'path': raw, 'error': data})
        else:
            rows.append({'path': raw, 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)})
    return {'rows': rows}


def op_sha_check(tree, op, _patch, _config):
    """Совпадает ли файл с суммой, которую кнопка посчитала из main (произвольную сумму кнопка не пропускает)."""
    raw, (root, parts) = op['path']
    data = tree.read(root, parts, MAX_HASH_FILE)
    if isinstance(data, str):
        return {'path': raw, 'error': data}
    return {'path': raw, 'matches': hmac.compare_digest(hashlib.sha256(data).hexdigest(), op['sha256'])}


def describe(name, info, dir_fd, root_dir):
    kind = ('dir' if stat.S_ISDIR(info.st_mode) else 'file' if stat.S_ISREG(info.st_mode)
            else 'link' if stat.S_ISLNK(info.st_mode) else 'other')
    if denied_name(name):
        return {'name': name, 'type': kind, 'hidden': 'запрещённое имя — сведения не выводятся'}
    row = {'name': name, 'type': kind, 'mode': stat.filemode(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
           'size': info.st_size, 'mtime': time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(info.st_mtime)), 'links': info.st_nlink}
    if kind == 'link' or (kind == 'file' and info.st_nlink != 1):
        # жёсткая ссылка может вести на файл вне белого списка (старый server.js), у симлинка size — длина цели:
        # размер и дату не выдаём (ревью A7-N1, N2)
        del row['size'], row['mtime']
        row['note'] = 'ссылка — размер и дата не выводятся'
    if kind == 'link':
        try:
            target = os.readlink(name, dir_fd=dir_fd)
            full = os.path.normpath(os.path.join(root_dir, target)) if not target.startswith('/') else os.path.normpath(target)
            row['link'] = 'внутри корня' if full.startswith(root_dir.rstrip('/') + '/') else 'вне корня'
        except OSError:
            row['link'] = 'не прочитана'
    return row


def op_ls(tree, op, _patch, _config):
    rows = []
    for raw, (root, parts) in op['paths']:
        refusal = tree.server_only(root, parts)
        if refusal:  # серверная сборка витрины: ни размера, ни дат (как и суммы)
            rows.append({'path': raw, 'error': refusal})
            continue
        try:
            info = tree.lstat(root, parts) if parts else os.stat(tree.roots[root])
        except FileNotFoundError:
            rows.append({'path': raw, 'error': 'нет такого пути'})
            continue
        except OSError:
            rows.append({'path': raw, 'error': 'нет доступа или ссылка в пути'})
            continue
        if stat.S_ISDIR(info.st_mode) and root == 'back':
            rows.append({'path': raw, 'error': 'каталоги серверной части не перечисляются — только файлы'})
            continue
        if not stat.S_ISDIR(info.st_mode):
            parent = tree.directory(root, parts[:-1])
            try:
                real = os.path.join(tree.roots[root], *parts[:-1])
                rows.append({'path': raw, 'entries': [describe(parts[-1], info, parent, real)]})
            finally:
                os.close(parent)
            continue
        fd = tree.directory(root, parts)
        try:
            names = sorted(os.listdir(fd))
            real = os.path.join(tree.roots[root], *parts)
            entries = [{'name': n, 'hidden': 'серверный файл витрины или имя с точкой — сведения не выводятся'}
                       if root == 'front' and (tree.server_only(root, parts + [n]) or n.startswith('.'))
                       else describe(n, os.stat(n, dir_fd=fd, follow_symlinks=False), fd, real) for n in names[:MAX_OUT_LINES]]
            row = {'path': raw, 'entries': entries}
            if len(names) > MAX_OUT_LINES:
                row['truncated'] = f'показано {MAX_OUT_LINES} из {len(names)}'
            rows.append(row)
        except OSError:
            rows.append({'path': raw, 'error': 'нет доступа'})
        finally:
            os.close(fd)
    return {'rows': rows}


def read_text(tree, path):
    raw, (root, parts) = path
    data = tree.read(root, parts, MAX_TEXT_FILE)
    if isinstance(data, str):
        return None, {'path': raw, 'error': data}
    if b'\0' in data[:8192]:
        return None, {'path': raw, 'error': 'двоичный файл'}
    return text_lines(data), None


def op_grep(tree, op, _patch, _config):
    lines, error = read_text(tree, op['path'])
    if error:
        return error
    hits = [(i, line) for i, line in enumerate(lines, 1) if op['text'] in line]
    result = {'path': op['path'][0], 'count': len(hits)}
    if op['count']:
        return result
    result['lines'] = [{'n': number, 'text': clip(line.rstrip('\r'))} for number, line in hits[:MAX_OUT_LINES]]
    if len(hits) > MAX_OUT_LINES:
        result['truncated'] = f'показано {MAX_OUT_LINES} из {len(hits)}'
    return result


def op_lines(tree, op, _patch, _config):
    lines, error = read_text(tree, op['path'])
    if error:
        return error
    if op['to'] > len(lines):
        return {'path': op['path'][0], 'error': f'в файле {len(lines)} строк'}
    body = '\n'.join(lines[op['from'] - 1:op['to']]).encode('utf-8')
    return {'path': op['path'][0], 'from': op['from'], 'to': op['to'], 'sha256': hashlib.sha256(body).hexdigest(),
            'base64': base64.b64encode(body).decode('ascii')}


def op_grep_files(tree, op, _patch, _config):
    raw, (root, parts) = op['under']
    needle = op['text'].encode('utf-8')
    found, seen, started, stopped = [], 0, time.monotonic(), None
    top = tree.directory(root, parts)
    try:
        stack = [(top, '/'.join(parts))]
        while stack and stopped is None:
            fd, prefix = stack.pop()
            try:
                names = sorted(os.listdir(fd))
                for name in names:
                    if seen >= MAX_WALK_FILES:
                        stopped = f'просмотрено {MAX_WALK_FILES} файлов — сузьте under'
                        break
                    if time.monotonic() - started > MAX_WALK_SECONDS:
                        stopped = f'{MAX_WALK_SECONDS} с — сузьте under'
                        break
                    if denied_name(name) or skip_walk(name) or (root == 'front' and name.startswith('.')):
                        continue
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    rel = f'{prefix}/{name}' if prefix else name
                    if stat.S_ISDIR(info.st_mode):
                        try:
                            stack.append((os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd), rel))
                        except OSError:
                            pass
                        continue
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_WALK_FILE:
                        continue
                    if tree.server_only(root, rel.split('/')):
                        continue  # серверная сборка витрины не просматривается
                    seen += 1
                    try:
                        data = tree.read(root, rel.split('/'), MAX_WALK_FILE)
                    except OSError:
                        continue
                    if isinstance(data, bytes) and needle in data:
                        found.append(f'{root}:{rel}')
                        if len(found) >= MAX_OUT_LINES:
                            stopped = f'найдено {MAX_OUT_LINES} файлов — сузьте under'
                            break
            finally:
                if fd != top:
                    os.close(fd)
    finally:
        for fd, _ in stack:
            os.close(fd)
        os.close(top)
    result = {'under': raw, 'files': sorted(found), 'scanned': seen}
    if stopped:
        result['truncated'] = stopped
    return result


def op_bundle_ctx(tree, op, _patch, _config):
    raw, (root, parts) = op['path']
    data = tree.read(root, parts, MAX_BUNDLE_FILE)
    if isinstance(data, str):
        return {'path': raw, 'error': data}
    text = data.decode('utf-8', 'replace')
    hits, start = [], 0
    while len(hits) < MAX_CTX_HITS:
        at = text.find(op['text'], start)
        if at < 0:
            break
        window = text[max(0, at - op['ctx']):at + len(op['text']) + op['ctx']].replace('\n', ' ')
        hits.append({'offset': at, 'text': window[:2 * MAX_CTX + MAX_TEXT + 40]})
        start = at + 1
    return {'path': raw, 'count': text.count(op['text']), 'hits': hits}


HANDLERS = {'sha': op_sha, 'ls': op_ls, 'sha_check': op_sha_check, 'patch_try': patching.op_patch_try,
            'grep': op_grep, 'lines': op_lines, 'grep_files': op_grep_files, 'bundle_ctx': op_bundle_ctx}


def run_ops(tree, ops, patch, config):
    results = []
    for op in ops:
        try:
            result = HANDLERS[op['op']](tree, op, patch, config)
        except Refuse:
            raise
        except OSError:
            result = {'error': 'нет доступа или ссылка в пути'}
        except subprocess.TimeoutExpired:
            result = {'error': 'git не уложился в 30 с'}
        results.append(dict({'op': op['op']}, **result))
    return results


def fit(response):
    """Ответ не больше MAX_OUTPUT: лишние результаты заменяются пометкой, а не обрезаются посередине."""
    text = json.dumps(response, ensure_ascii=False, sort_keys=True)
    while len(text.encode('utf-8')) > MAX_OUTPUT and response['results']:
        dropped = next((r for r in reversed(response['results']) if 'truncated_output' not in r), None)
        if dropped is None:
            response['results'] = response['results'][:-1]
        else:
            index = response['results'].index(dropped)
            response['results'][index] = {'op': dropped['op'], 'truncated_output': f'ответ больше {MAX_OUTPUT} байт — запросите отдельно'}
        text = json.dumps(response, ensure_ascii=False, sort_keys=True)
    return text


# ---------------------------------------------------------------- вход

def read_stdin(stream, args):
    raw = stream.read(2 * (MAX_REQUEST_BYTES + MAX_PATCH_BYTES) + 16)
    lines = raw.split(b'\n')
    if len(lines) < 2 or any(lines[2:]):
        raise Refuse('stdin: две строки base64 — запрос и патч')
    try:
        request = base64.b64decode(lines[0], validate=True)
        patch = base64.b64decode(lines[1], validate=True)
    except (binascii.Error, ValueError):
        raise Refuse('stdin: не base64') from None
    if len(request) > MAX_REQUEST_BYTES or len(patch) > MAX_PATCH_BYTES:
        raise Refuse('запрос или патч больше лимита')
    if hashlib.sha256(request).hexdigest() != args['request']:
        raise Refuse('запрос не тот, что подписан')
    if (hashlib.sha256(patch).hexdigest() if patch else '-') != args['patch']:
        raise Refuse('патч не тот, что подписан')
    return request, patch


def log_line(config, args, ops, status):
    """Журнал §17 на сервере: без содержимого файлов, только что и когда спрашивали."""
    asked = [f"{o['op']}:" + ','.join(p for p, _ in o.get('paths', [])) if 'paths' in o
             else f"{o['op']}:" + (o.get('path') or o.get('under') or ('', ''))[0] for o in ops]
    entry = {'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'issue': args.get('issue'),
             'request': args.get('request'), 'nonce': args.get('nonce'), 'ops': asked, 'status': status}
    try:
        with open(config['log_file'], 'a', encoding='utf-8') as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + '\n')
    except OSError:
        pass


def limit_process():
    try:
        import resource  # noqa: PLC0415
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
        resource.setrlimit(resource.RLIMIT_CPU, (90, 90))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass
    os.umask(0o077)


def load_config(path):
    with open(path, encoding='utf-8') as handle:
        config = json.load(handle)
    need = {'roots', 'key_file', 'state_file', 'work_dir', 'log_file', 'lib_dir'}
    if not need <= set(config) or set(config['roots']) != set(ROOTS):
        raise Refuse('настройки осмотрщика неполные')
    return config


def main(command=None, stdin=None, stdout=None, config_path=CONFIG_PATH, now=None):
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    command = os.environ.get('SSH_ORIGINAL_COMMAND', '') if command is None else command
    args, ops, config = {}, [], None
    try:
        limit_process()
        config = load_config(config_path)
        match = COMMAND.fullmatch(command)
        if not match:
            raise Refuse('аргументы не по шаблону (inspect issue=… request=… patch=… expires=… nonce=… approval=…)')
        args = match.groupdict()
        request, patch = read_stdin(stdin, args)
        sys.path.insert(0, config['lib_dir'])
        try:
            import approval  # noqa: PLC0415 — копия scripts/prod-publish/approval.py, ставится установщиком
        finally:
            sys.path.pop(0)
        verify(config, args, int(time.time()) if now is None else now, approval)
        ops = validate_request(request, bool(patch))
        results = run_ops(Tree(config['roots']), ops, patch, config)
        response = {'v': VERSION, 'status': 'OK', 'issue': int(args['issue']), 'request': args['request'],
                    'nonce': args['nonce'], 'results': results}
        stdout.write(fit(response) + '\n')
        log_line(config, args, ops, 'OK')
        return 0
    except (Refuse, SystemExit, OSError, ValueError) as error:
        reason = str(error) if isinstance(error, Refuse) else 'замок или настройки не готовы'
        stdout.write(json.dumps({'v': VERSION, 'status': 'REFUSED', 'reason': reason, 'nonce': args.get('nonce')},
                                ensure_ascii=False) + '\n')
        if config:
            log_line(config, args, ops, 'REFUSED: ' + reason)
        return 1


if __name__ == '__main__':
    sys.exit(main())
