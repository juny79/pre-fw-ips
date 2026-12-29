#!/bin/bash
# 설치 프로그램 시험. 시스템에 서비스를 실제로 설치하므로 버려도 되는 시험 장비에서만 실행한다.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
folder=$(mktemp -d /srv/pfw-test.XXXX)
wait_gone() { for _ in $(seq 100); do [[ -e $1 ]] || return 0; sleep 0.2; done; journalctl -u pfw-av -n 30 --no-pager; echo "실패: $2"; exit 1; }

work=$(mktemp -d)
python3 "$here/fake_ems.py" 18099 "$work/received" & fake=$!
trap 'kill $fake' EXIT
echo lab-token > "$work/token"
wait_received() { for _ in $(seq 150); do grep -aq -- "$1" "$work/received" 2>/dev/null && return 0; sleep 0.2; done; journalctl -u pfw-av -n 30 --no-pager; echo "실패: $2"; exit 1; }
sleep 1

bash "$here/../linux/install.sh" --source "$1" --quarantine --folder "$folder" --server http://127.0.0.1:18099 --token-file "$work/token"
wait_received '^/api/v1/agent/inventory .*"program": *"sshd\|^/api/v1/agent/inventory .*"program": *"systemd' "자산 정보가 오지 않음"
logger -t pfw-test "log-vault-check-$$"
wait_received "^/api/v1/agent/logs .*log-vault-check-$$" "운영체제 로그가 오지 않음"
echo PFW-AV-HARMLESS-TEST-0001-DETECT-ME > "$folder/a.txt"
wait_gone "$folder/a.txt" "격리되지 않음"
systemctl kill -s KILL pfw-av
sleep 8
echo PFW-AV-HARMLESS-TEST-0001-DETECT-ME > "$folder/b.txt"
wait_gone "$folder/b.txt" "강제 종료 뒤 다시 시작되지 않음"
[[ $(stat -c '%a %U' /var/lib/pfw-av) == "700 root" ]]
bash "$here/../linux/install.sh" --source "$1" --quarantine --no-collect --folder "$folder"   # 다시 설치(업데이트)
! grep -q '"collect": *true' /var/lib/pfw-av/config.json
bash "$here/../linux/install.sh" --source "$1" --collect-only                              # 다른 백신을 쓰는 서버
echo PFW-AV-HARMLESS-TEST-0001-DETECT-ME > "$folder/c.txt"
logger -t pfw-test "collect-only-check-$$"
wait_received "^/api/v1/agent/logs .*collect-only-check-$$" "로그만 모으는 방식에서 로그가 오지 않음"
[[ -e $folder/c.txt ]]; rm "$folder/c.txt"
bash "$here/../linux/uninstall.sh"
[[ ! -e /usr/local/sbin/pfw-av && -d /var/lib/pfw-av ]]
rmdir "$folder"
rm -r "$work"
echo "설치 프로그램 시험 통과"
