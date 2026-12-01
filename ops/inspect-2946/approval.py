#!/usr/bin/env python3
"""PROD-01 (#154): замок кнопки живого сайта — одноразовое разрешение выпуска, подписанное ключом Claude.

Решение владельца 16.10.2026: на прод выкладывает только Claude по её слову в чате; сотрудники и их агенты — нет
(песочница без изменений). «Только этот Claude» по аккаунту GitHub не проверить (все агенты с токеном владельца видны
как JSMJapan), поэтому ключ подписи хранится только в секретах среды Claude Code владельца (переменная
JSM_PROD_RELEASE_KEY) и на сервере (файл только для root). Ключ SSH в GitHub и правка кнопки без подписи не выкладывают.

Разрешение — HMAC-SHA256 над строкой «jsm-prod-v2|режим|PR|коммит слияния|sha256 патча|корзина/вход|срок|номер»:
оно привязано к одному выпуску (режим, PR, коммит, содержимое патча, разрешены ли файлы корзины/оплаты/входа), живёт до
срока (не больше 20 минут) и принимается один раз.

PROD-02b (#855): серверная часть подписывается своей строкой
«jsm-prod-v3|back|режим|PR|коммит|sha256|корзина/вход|сумма «до»|срок|номер» (--target back --before …). Сумма «до» —
BEFORE_DIGEST, которую робот печатает в check: deploy подписывается на то состояние сервера, что видел check («-» — для
check). Подпись витрины к ней не подходит и наоборот; строка витрины не менялась.

ВАЖНО: подписывать в отдельной среде Claude, где нет кода этого репозитория (см. docs/releases/PROD_PUBLISH.md): любой код,
запущенный в среде с ключом (тесты, хуки, скрипты из веток), может его унести. Этот файл — для робота и для тестов.

Только стандартная библиотека Python 3.

  approval.py new --file ПУТЬ                                   (сервер, root) создать ключ, показать его один раз
  approval.py sign --mode M --pr N --sha S --patch P [--sensitive yes|no] [--target front|back] [--before 64hex|-] [--ttl С]
                                                                ключ из JSM_PROD_RELEASE_KEY;
                                                                печатает «expires=… nonce=… approval=…»
  approval.py verify --key-file F --state-file S --mode M --pr N --sha S --patch P --sensitive yes|no
                     [--target front|back] [--before 64hex|-] --expires E --nonce X --approval A

Коды выхода verify: 0 — разрешение верно и теперь использовано; 1 — неверно, просрочено, уже использовано или плохой
формат; 3 — замок не настроен или его журнал испорчен (нет ключа, ключ виден другим, файл одноразовых номеров не читается).
Робот считает ЛЮБОЙ ненулевой код отказом.
"""
import argparse
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import time

VERSION = 'jsm-prod-v2'
VERSION_BACK = 'jsm-prod-v3'  # PROD-02b: серверная часть — своя строка с полем «куда»
DEFAULT_TTL = 900           # 15 минут: очередь кнопки, checkout и проверки PR до робота
MAX_TTL = 1200              # подпись дольше 20 минут не принимается, даже если её так выписали
CLOCK_SKEW = 60             # часы Claude и сервера могут расходиться (обе стороны с NTP)
KEY_HEX = re.compile(r'[0-9a-f]{64}')
FIELDS = {
    'mode': re.compile(r'(check|deploy)'),
    'pr': re.compile(r'[0-9]{1,7}'),
    'sha': re.compile(r'[0-9a-f]{40}'),
    'patch': re.compile(r'[0-9a-f]{64}'),
    'sensitive': re.compile(r'(yes|no)'),
    'target': re.compile(r'(front|back)'),
    'before': re.compile(r'([0-9a-f]{64}|-)'),
    'expires': re.compile(r'[0-9]{10}'),
    'nonce': re.compile(r'[0-9a-f]{32}'),
    'approval': re.compile(r'[0-9a-f]{64}'),
}


def message(mode, pr, sha, patch, sensitive, expires, nonce, target='front', before='-'):
    if target == 'back':
        return f'{VERSION_BACK}|back|{mode}|{pr}|{sha}|{patch}|{sensitive}|{before}|{expires}|{nonce}'.encode('ascii')
    return f'{VERSION}|{mode}|{pr}|{sha}|{patch}|{sensitive}|{expires}|{nonce}'.encode('ascii')


def signature(key_hex, mode, pr, sha, patch, sensitive, expires, nonce, target='front', before='-'):
    text = message(mode, pr, sha, patch, sensitive, expires, nonce, target, before)
    return hmac.new(bytes.fromhex(key_hex), text, hashlib.sha256).hexdigest()


def well_formed(**values):
    return all(isinstance(values.get(name), str) and pattern.fullmatch(values[name]) for name, pattern in FIELDS.items()
               if name in values)


def check(key_hex, values, now, used):
    """Причина отказа или None. used — уже принятые номера (одноразовость)."""
    if not well_formed(**values):
        return 'плохой формат разрешения'
    expires = int(values['expires'])
    if now > expires:
        return 'разрешение просрочено'
    if expires - now > MAX_TTL + CLOCK_SKEW:
        return 'срок разрешения длиннее 20 минут'
    expected = signature(key_hex, values['mode'], values['pr'], values['sha'], values['patch'], values['sensitive'],
                         values['expires'], values['nonce'], values.get('target', 'front'), values.get('before', '-'))
    if not hmac.compare_digest(expected, values['approval']):
        return 'подпись не подходит (не тот выпуск, режим или ключ)'
    if values['nonce'] in used:
        return 'разрешение уже использовано'
    return None


def read_key(path):
    try:
        info = os.stat(path)
    except OSError:
        print(f'Замок не настроен: нет ключа {path}', file=sys.stderr)
        raise SystemExit(3)
    if info.st_mode & 0o077:
        print(f'Ключ {path} доступен другим пользователям: исправьте права (chmod 600)', file=sys.stderr)
        raise SystemExit(3)
    try:
        key = open(path, encoding='ascii').read().strip()
    except OSError:
        raise SystemExit(3)
    if not KEY_HEX.fullmatch(key):
        print(f'Ключ {path} испорчен: ожидается 64 шестнадцатеричных символа', file=sys.stderr)
        raise SystemExit(3)
    return key


def _read_used(state_file):
    """Уже принятые номера. Файл испорчен — отказ (код 3), а не «начать с чистого листа»: иначе повтор снова пройдёт."""
    try:
        with open(state_file, encoding='utf-8') as handle:
            text = handle.read()
    except FileNotFoundError:
        return {}
    try:
        state = json.loads(text)
        used = state['used']
        if not isinstance(used, dict) or not all(isinstance(k, str) and isinstance(v, int) for k, v in used.items()):
            raise ValueError
        return used
    except (ValueError, KeyError, TypeError):
        print(f'Журнал одноразовых номеров {state_file} испорчен: замок закрыт. Удалять его можно не раньше чем через '
              f'{(MAX_TTL + CLOCK_SKEW) // 60 + 1} минут после последней выкладки (иначе неистёкшие разрешения снова пройдут)', file=sys.stderr)
        raise SystemExit(3)


def _write_used(state_file, used):
    """Атомарно: временный файл, fsync, rename — при нехватке места старый журнал остаётся целым."""
    folder = os.path.dirname(os.path.abspath(state_file))
    fd, temp = tempfile.mkstemp(dir=folder, prefix='.approval-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(json.dumps({'used': used}))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, state_file)
    except BaseException:
        if os.path.exists(temp):
            os.remove(temp)
        raise


def cmd_verify(key_file, state_file, values, now):
    key = read_key(key_file)
    lock_fd = os.open(state_file + '.lock', os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(lock_fd, 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        used = {nonce: until for nonce, until in _read_used(state_file).items() if until >= now - CLOCK_SKEW}
        problem = check(key, values, now, used)
        if problem is None:
            used[values['nonce']] = int(values['expires'])
            try:
                _write_used(state_file, used)
            except OSError as error:
                print(f'Не записан журнал одноразовых номеров ({error}): разрешение не принято', file=sys.stderr)
                return 3
    if problem:
        print(f'Разрешение отклонено: {problem}', file=sys.stderr)
        return 1
    return 0


def cmd_sign(values, ttl, now):
    key = (os.environ.get('JSM_PROD_RELEASE_KEY') or '').strip().lower()
    if not KEY_HEX.fullmatch(key):
        print('Нет ключа выпуска: переменная JSM_PROD_RELEASE_KEY в секретах среды Claude Code не задана или испорчена', file=sys.stderr)
        return 3
    if not 60 <= ttl <= MAX_TTL:
        print(f'Срок разрешения — от 60 до {MAX_TTL} секунд', file=sys.stderr)
        return 1
    if not well_formed(**values):
        print('Плохой формат: mode check|deploy, pr — цифры, sha — 40 hex, patch — 64 hex, sensitive yes|no, target front|back', file=sys.stderr)
        return 1
    expires = str(now + ttl)
    nonce = secrets.token_hex(16)
    approval = signature(key, values['mode'], values['pr'], values['sha'], values['patch'], values['sensitive'], expires, nonce,
                         values.get('target', 'front'), values.get('before', '-'))
    print(f'expires={expires} nonce={nonce} approval={approval}')
    return 0


def cmd_new(file_path):
    """Ключ создаётся молча: его не видит сессия, которая ставит робота. Владелец сама копирует его в среду Claude."""
    key = secrets.token_hex(32)
    fd = os.open(file_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='ascii') as handle:
        handle.write(key + '\n')
    print(f'Ключ выпуска создан: {file_path} (права 600). Значение здесь не показывается.')
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    new = sub.add_parser('new')
    new.add_argument('--file', required=True)
    sign = sub.add_parser('sign')
    verify = sub.add_parser('verify')
    for p in (sign, verify):
        for name in ('mode', 'pr', 'sha', 'patch'):
            p.add_argument(f'--{name}', required=True)
    sign.add_argument('--sensitive', default='no')
    verify.add_argument('--sensitive', required=True)
    for p in (sign, verify):
        p.add_argument('--target', default='front')
        p.add_argument('--before', default='-')
    sign.add_argument('--ttl', type=int, default=DEFAULT_TTL)
    sign.add_argument('--now', type=int, help='только для тестов')
    verify.add_argument('--key-file', required=True)
    verify.add_argument('--state-file', required=True)
    for name in ('expires', 'nonce', 'approval'):
        verify.add_argument(f'--{name}', required=True)
    verify.add_argument('--now', type=int, help='только для тестов: робот этот параметр не передаёт')
    args = parser.parse_args(argv)
    now = int(time.time())
    if args.command == 'new':
        return cmd_new(args.file)
    values = {name: getattr(args, name) for name in ('mode', 'pr', 'sha', 'patch', 'sensitive', 'target', 'before')}
    if args.command == 'sign':
        return cmd_sign(values, args.ttl, args.now if args.now is not None else now)
    values.update({name: getattr(args, name) for name in ('expires', 'nonce', 'approval')})
    return cmd_verify(args.key_file, args.state_file, values, args.now if args.now is not None else now)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
