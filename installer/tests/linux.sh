#!/bin/bash
# 설치 프로그램 시험. 시스템에 서비스를 실제로 설치하므로 버려도 되는 시험 장비에서만 실행한다.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
folder=$(mktemp -d /srv/pfw-test.XXXX)
wait_gone() { for _ in $(seq 100); do [[ -e $1 ]] || return 0; sleep 0.2; done; journalctl -u pfw-av -n 30 --no-pager; echo "실패: $2"; exit 1; }

bash "$here/../linux/install.sh" --source "$1" --quarantine --folder "$folder"
echo PFW-AV-HARMLESS-TEST-0001-DETECT-ME > "$folder/a.txt"
wait_gone "$folder/a.txt" "격리되지 않음"
systemctl kill -s KILL pfw-av
sleep 8
echo PFW-AV-HARMLESS-TEST-0001-DETECT-ME > "$folder/b.txt"
wait_gone "$folder/b.txt" "강제 종료 뒤 다시 시작되지 않음"
[[ $(stat -c '%a %U' /var/lib/pfw-av) == "700 root" ]]
bash "$here/../linux/install.sh" --source "$1" --quarantine --folder "$folder"   # 다시 설치(업데이트)
bash "$here/../linux/uninstall.sh"
[[ ! -e /usr/local/sbin/pfw-av && -d /var/lib/pfw-av ]]
rmdir "$folder"
echo "설치 프로그램 시험 통과"
