#!/bin/bash
# #2946 «Посмотреть сервер»: установка осмотрщика ТОЛЬКО НА ЧТЕНИЕ. ОДИН РАЗ, от root, по отдельному «да» владелицы
# на установку (вопрос 2 плана: как доставить на сервер). Запуск из клона репозитория на слитом коммите:
#   bash infra/inspect/install.sh "ssh-ed25519 AAAA… server-inspect" [--back DIR] [--front DIR] [--list-readable]
# По умолчанию корни прода: /var/www/jsmjapan.com-back и /var/www/jsmjapan.com-front (на песочнице — указать свои).
# Что делает (повторный запуск ничего не ломает):
#   - пользователь jsm-inspect: без пароля (заблокирован), без sudo, без групп сайта;
#   - осмотрщик /usr/local/sbin/jsm-inspect и /usr/local/lib/jsm-inspect/ (root, менять пользователь не может);
#   - настройки /etc/jsm-inspect/config.json (root, 644);
#   - ключ подписи /etc/jsm-inspect/inspect.key = HMAC(ключ выпуска, "jsm-inspect-key-v1") — НЕ показывается;
#     владелец jsm-inspect, 400. Ключ выпуска /etc/jsm-deploy/release.key не копируется и не меняется;
#   - /home/jsm-inspect/.ssh/authorized_keys (владелец root): ключ кнопки только с командой осмотрщика, restrict.
# Чего НЕ делает: не трогает сайт, права файлов сайта, .env, БД, pm2, PHP, sshd_config, ключи root и кнопки выкладки.
# Если sshd пускает только перечисленных пользователей (AllowUsers/AllowGroups) — останавливается и говорит об этом.
# Откат: bash infra/inspect/uninstall.sh
set -euo pipefail

COMMAND='command="/usr/bin/ionice -c3 /usr/bin/nice -n 19 /usr/bin/timeout -k 5 90 /usr/bin/python3 -I -B /usr/local/sbin/jsm-inspect",restrict'
USER_NAME=jsm-inspect
BACK=/var/www/jsmjapan.com-back
FRONT=/var/www/jsmjapan.com-front
RELEASE_KEY=/etc/jsm-deploy/release.key

# последняя строка вывода — код итога (для кнопки в публичном jsm-release-control: только код и число, без путей)
fail() { echo "$2"; echo "JSM_INSPECT_RESULT=$1"; exit 1; }

valid_key() {
  local key="$1"
  [[ "$key" != *$'\n'* && "$key" != *$'\r'* ]] || return 1
  [[ "$key" =~ ^ssh-ed25519\ AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}(\ [A-Za-z0-9._@-]{1,64})?$ ]]
}

PUB="${1:-}"
shift || true
while [ $# -gt 0 ]; do
  case "$1" in
    --back) BACK="$2"; shift 2 ;;
    --front) FRONT="$2"; shift 2 ;;
    --list-readable) LIST_READABLE=1; shift ;;
    *) fail BAD_ARGUMENT "Непонятный аргумент: $1" ;;
  esac
done
[ "$(id -u)" = 0 ] || fail NOT_ROOT "Нужен root"
valid_key "$PUB" || fail BAD_PUBKEY "Первый аргумент — открытый ключ кнопки осмотра: одна строка ssh-ed25519 …"
for dir in "$BACK" "$FRONT"; do
  [[ "$dir" =~ ^/[A-Za-z0-9._/-]+$ && -d "$dir" && ! -L "$dir" ]] || fail BAD_SITE_ROOT "Корень сайта не найден или ссылка: $dir"
done
[ -f "$RELEASE_KEY" ] || fail NO_RELEASE_KEY "Нет $RELEASE_KEY (замок кнопки выкладки): осмотрщику не из чего получить ключ подписи"
command -v git >/dev/null || fail NO_GIT "Нет git: нужен для примерки патча"
for tool in /usr/bin/ionice /usr/bin/nice /usr/bin/timeout /usr/bin/python3; do
  [ -x "$tool" ] || fail NO_TOOL "Нет $tool"
done
python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' || fail OLD_PYTHON "Нужен Python 3.8+"

SSHD=$(sshd -T 2>/dev/null || true)
if echo "$SSHD" | grep -Eqi '^(allowusers|allowgroups) '; then
  echo "$SSHD" | grep -Eqi "^allowusers .*\b$USER_NAME\b" || {
    fail SSHD_ALLOWLIST "sshd пускает только перечисленных пользователей (AllowUsers/AllowGroups); sshd_config установщик не меняет — нужно отдельное решение владелицы. Ничего не установлено."; }
fi

HERE=$(cd "$(dirname "$0")/../.." && pwd)

if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir /home/$USER_NAME --shell /bin/sh --user-group "$USER_NAME"
fi
passwd -l "$USER_NAME" >/dev/null
# только своя группа: ни www-data, ни sudo, ни adm
usermod -G "" "$USER_NAME"
# домашняя папка принадлежит root: пользователь не может подменить .ssh переименованием; писать он может только в /var/lib/jsm-inspect
chown root:"$USER_NAME" /home/$USER_NAME && chmod 750 /home/$USER_NAME

install -d -o root -g root -m 755 /usr/local/lib/jsm-inspect /etc/jsm-inspect
install -o root -g root -m 644 "$HERE/infra/inspect/jsm_inspect.py" /usr/local/lib/jsm-inspect/jsm_inspect.py
install -o root -g root -m 644 "$HERE/infra/inspect/jsm_patch.py" /usr/local/lib/jsm-inspect/jsm_patch.py
install -o root -g root -m 644 "$HERE/scripts/prod-publish/approval.py" /usr/local/lib/jsm-inspect/approval.py
install -o root -g root -m 755 "$HERE/infra/inspect/jsm-inspect" /usr/local/sbin/jsm-inspect
install -d -o "$USER_NAME" -g "$USER_NAME" -m 700 /var/lib/jsm-inspect /var/lib/jsm-inspect/work
install -d -o "$USER_NAME" -g "$USER_NAME" -m 750 /var/log/jsm-inspect

python3 -I -B - "$BACK" "$FRONT" <<'PY'
import json, sys
config = {'roots': {'back': sys.argv[1], 'front': sys.argv[2]}, 'key_file': '/etc/jsm-inspect/inspect.key',
          'state_file': '/var/lib/jsm-inspect/nonces.json', 'work_dir': '/var/lib/jsm-inspect/work',
          'log_file': '/var/log/jsm-inspect/inspect.log', 'lib_dir': '/usr/local/lib/jsm-inspect'}
with open('/etc/jsm-inspect/config.json.new', 'w', encoding='utf-8') as handle:
    json.dump(config, handle, indent=1)
PY
chmod 644 /etc/jsm-inspect/config.json.new && mv /etc/jsm-inspect/config.json.new /etc/jsm-inspect/config.json

# производный ключ: значение не печатается; файл создаётся сразу с правами 400 на jsm-inspect
umask 077
python3 -I -B - "$RELEASE_KEY" <<'PY' > /etc/jsm-inspect/inspect.key.new
import sys
sys.path.insert(0, '/usr/local/lib/jsm-inspect')
import jsm_inspect
key = open(sys.argv[1], encoding='ascii').read().strip()
print(jsm_inspect.derive_key(key))
PY
chown "$USER_NAME:$USER_NAME" /etc/jsm-inspect/inspect.key.new && chmod 400 /etc/jsm-inspect/inspect.key.new
mv /etc/jsm-inspect/inspect.key.new /etc/jsm-inspect/inspect.key
umask 022

# ключ кнопки: файл и папка принадлежат root — пользователь не может их поправить
install -d -o root -g "$USER_NAME" -m 750 /home/$USER_NAME/.ssh
printf '%s %s\n' "$COMMAND" "$PUB" > /home/$USER_NAME/.ssh/authorized_keys.new
chown root:"$USER_NAME" /home/$USER_NAME/.ssh/authorized_keys.new && chmod 640 /home/$USER_NAME/.ssh/authorized_keys.new
mv /home/$USER_NAME/.ssh/authorized_keys.new /home/$USER_NAME/.ssh/authorized_keys

# самопроверка: пользователь не читает ключ выпуска и не имеет sudo
if runuser -u "$USER_NAME" -- test -r "$RELEASE_KEY"; then
  bash "$HERE/infra/inspect/uninstall.sh"
  fail USER_READS_RELEASE_KEY "ОСТАНОВКА: jsm-inspect может читать $RELEASE_KEY — проверьте права (нужно 600 root). Установка удалена."
fi
# не пишет в сайт: ни одного файла или каталога, доступного ему на запись (иначе — удалить установку)
WRITABLE=$(runuser -u "$USER_NAME" -- find "$BACK" "$FRONT" -writable -print -quit 2>/dev/null || true)
if [ -n "$WRITABLE" ]; then
  bash "$HERE/infra/inspect/uninstall.sh"
  fail USER_WRITES_SITE "ОСТАНОВКА: jsm-inspect может писать в папку сайта. Установка удалена."
fi
if runuser -u "$USER_NAME" -- sudo -n true 2>/dev/null; then
  bash "$HERE/infra/inspect/uninstall.sh"
  fail USER_HAS_SUDO "ОСТАНОВКА: у jsm-inspect есть sudo. Установка удалена."
fi

echo "Установлено. Корни: $BACK, $FRONT. Ключ подписи осмотра записан, значение не показывалось."
# запрещённые по имени файлы, которые сейчас читаемы всеми: права не меняются; по умолчанию — только число
READABLE=$(find "$BACK" "$FRONT" -maxdepth 5 \( -name 'node_modules' -o -name 'vendor' \) -prune -o -type f \
  \( -name '.env*' -o -name '*-local.php' -o -name '*.key' -o -name '*.pem' \) -perm -o+r -print 2>/dev/null)
if [ "${LIST_READABLE:-0}" = 1 ]; then echo "$READABLE" | head -50; fi
echo "Запрещённых по имени файлов, читаемых всеми: $(printf '%s' "$READABLE" | grep -c . || true) (осмотрщик их всё равно не читает)"
# сколько конфигурационных файлов пользователь может прочитать (как текст осмотрщик их всё равно не выдаёт — только sum)
CONFIGS=$(runuser -u "$USER_NAME" -- find "$BACK" "$FRONT" -maxdepth 6 \( -name 'node_modules' -o -name 'vendor' \) -prune -o -type f \
  -path '*/config/*' -readable -print 2>/dev/null | grep -c . || true)
echo "Конфигурационных файлов, читаемых jsm-inspect: $CONFIGS (осмотрщик их не выдаёт: ни текста, ни сумм серверных конфигов)"
echo "JSM_INSPECT_RESULT=INSTALLED readable_denied=$(printf '%s' "$READABLE" | grep -c . || true)"
