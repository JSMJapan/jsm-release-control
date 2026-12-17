#!/bin/bash
# #2946: удаление осмотрщика «Посмотреть сервер». От root. Сайт, root, кнопка выкладки и её ключ не затрагиваются.
# Журнал /var/log/jsm-inspect/ оставляется (запись §17); удалить его можно вручную после переноса в журнал.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Нужен root"; echo "JSM_INSPECT_RESULT=NOT_ROOT"; exit 1; }
# сначала закрыть вход (ключ), потом всё остальное; домашняя папка принадлежит root — удаляем её сами, не userdel -r
rm -f /home/jsm-inspect/.ssh/authorized_keys
if id jsm-inspect >/dev/null 2>&1; then
  pkill -u jsm-inspect 2>/dev/null || true
  userdel jsm-inspect || true
fi
rm -rf /home/jsm-inspect /usr/local/lib/jsm-inspect /etc/jsm-inspect /var/lib/jsm-inspect
rm -f /usr/local/sbin/jsm-inspect
if id jsm-inspect >/dev/null 2>&1 || [ -e /usr/local/sbin/jsm-inspect ] || [ -e /etc/jsm-inspect ] || [ -e /home/jsm-inspect ]; then
  echo "Удалено не полностью — проверьте вручную"; echo "JSM_INSPECT_RESULT=UNINSTALL_INCOMPLETE"; exit 1
fi
echo "Осмотрщик удалён. Журнал оставлен: /var/log/jsm-inspect/ (если был)."
echo "JSM_INSPECT_RESULT=UNINSTALLED"
