"""#2946: примерка патча (`patch_try`) во временной копии — вынесено из jsm_inspect.py (правило «файл ≤ 800 строк»).

Рабочие файлы не трогаются: копии нужных файлов кладутся во временную папку, там `git apply --check` и `git apply -v`,
возвращаются суммы BEFORE/AFTER, папка удаляется всегда. Патч — только файл docs/releases/*.patch из main (это проверяет
кнопка: ключ SSH есть только у неё), поэтому «догадку» контекстом патча подставить нельзя без ревью и слияния.
Суммы AFTER кнопка показывает, только если они совпали с файлом из main.
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time


def _ji():
    import jsm_inspect  # noqa: PLC0415 — общие Refuse и чтение; модуль уже загружен точкой входа
    return jsm_inspect


MODE_LINE = re.compile(r'^(new file mode|deleted file mode|old mode|new mode|index [0-9a-fA-F]+\.\.[0-9a-fA-F]+) +([0-7]+)\s*$')


def forbidden_mode(line):
    """Режим файла в патче — только обычный файл: ссылка (0120000 и т. п.), подмодуль, исполняемость — отказ."""
    match = MODE_LINE.match(line)
    if not match:
        return line.startswith(('new file mode', 'deleted file mode', 'old mode', 'new mode'))  # непонятная запись
    return int(match.group(2), 8) not in (0o100644,)

PATCH_PREFIX = {'back': 'legacy/backend/', 'front': 'site/frontend/'}  # как в репозитории; на сервере — от корня


def patch_targets(patch, allowed, root):
    """Файлы патча — только из списка запроса; ссылки, подмодули, переименования, двоичные части — отказ.
    Пути патча — от корня (a/api/x.php) или как в репозитории (a/legacy/backend/api/x.php, тогда git apply -p3)."""
    names, prefixed = [], set()
    for line in patch.decode('utf-8', 'replace').splitlines():
        if forbidden_mode(line):
            raise _ji().Refuse('в патче символическая ссылка, подмодуль или необычный режим файла (только 100644)')
        if line.startswith(('rename from', 'rename to', 'copy from', 'copy to', 'GIT binary patch', 'Binary files')):
            raise _ji().Refuse('в патче переименование, копия или двоичная часть')
        if line.startswith('diff --git '):
            match = re.fullmatch(r'diff --git a/(\S+) b/(\S+)', line)
            name = match.group(2) if match and match.group(1) == match.group(2) else None
            if name and name.startswith(PATCH_PREFIX[root]):
                name = name[len(PATCH_PREFIX[root]):]
                prefixed.add(True)
            elif name:
                prefixed.add(False)
            if name is None or name not in allowed:
                raise _ji().Refuse(f'патч трогает файл вне списка запроса: {line[11:131]}')
            names.append(name)
    if not names:
        raise _ji().Refuse('в патче нет файлов (нужен формат git diff)')
    if len(prefixed) > 1:
        raise _ji().Refuse('в патче смешаны пути от корня и из репозитория')
    return names, 3 if True in prefixed else 1


def git(args, cwd):
    env = {'PATH': '/usr/bin:/bin', 'HOME': cwd, 'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
           'GIT_CEILING_DIRECTORIES': os.path.dirname(cwd)}
    return subprocess.run(['git', *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                          check=False)


def sweep_work(folder, now=None, age=600):
    """Временные папки прошлых примерок, оставшиеся после убийства по таймауту, — удалить (старше 10 минут)."""
    now = time.time() if now is None else now
    for name in os.listdir(folder):
        path = os.path.join(folder, name)
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if name.startswith('try-') and stat.S_ISDIR(info.st_mode) and now - info.st_mtime > age:
            shutil.rmtree(path, ignore_errors=True)


def op_patch_try(tree, op, patch, config):
    allowed = {'/'.join(parts[1]) for _raw, parts in op['paths']}
    names, strip = patch_targets(patch, allowed, op['root'])
    level = f'-p{strip}'
    sweep_work(config['work_dir'])
    work = tempfile.mkdtemp(prefix='try-', dir=config['work_dir'])
    try:
        files = os.path.join(work, 'files')
        os.mkdir(files, 0o700)
        before = {}
        for raw, (root, parts) in op['paths']:
            rel = '/'.join(parts)
            data = tree.read(root, parts, _ji().MAX_TEXT_FILE)
            if isinstance(data, str):
                if data != 'нет такого файла':
                    return {'root': op['root'], 'error': f'{raw}: {data}'}
                before[rel] = None
                continue
            if b'\0' in data[:8192]:
                return {'root': op['root'], 'error': f'{raw}: двоичный файл'}
            os.makedirs(os.path.join(files, *parts[:-1]), 0o700, exist_ok=True)
            with open(os.path.join(files, *parts), 'xb') as handle:
                handle.write(data)
            before[rel] = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
        patch_file = os.path.join(work, 'change.patch')
        with open(patch_file, 'xb') as handle:
            handle.write(patch)
        numstat = git(['apply', level, '--numstat', patch_file], files)
        listed = {line.split('\t')[-1] for line in numstat.stdout.decode('utf-8', 'replace').splitlines() if line}
        if numstat.returncode != 0 or not listed <= allowed or listed != set(names):
            return {'root': op['root'], 'check': 'fail', 'reason': 'git видит в патче другие файлы'}
        checked = git(['apply', level, '--check', patch_file], files)
        if checked.returncode != 0:
            # только «ложится / не ложится»: строки git (номера строк, сдвиг) рассказали бы о правках на живом сервере (A4)
            return {'root': op['root'], 'check': 'fail', 'before': before}
        applied = git(['apply', level, patch_file], files)
        after = {}
        for rel in sorted(allowed):
            path = os.path.join(files, *rel.split('/'))
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, 'rb') as handle:
                    data = handle.read()
                after[rel] = {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}
            else:
                after[rel] = None
        return {'root': op['root'], 'check': 'ok' if applied.returncode == 0 else 'fail',
                'before': before, 'after': after}
    finally:
        shutil.rmtree(work, ignore_errors=True)
