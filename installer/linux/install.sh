#!/bin/bash
# 백신 에이전트를 systemd 서비스로 설치하거나 새 버전으로 바꾼다.
#   sudo ./install.sh --server https://10.77.10.5:8090 --ca ems-ca.pem [--folder /opt/app/webapps]
# 악성 파일을 자동 격리하려면 --quarantine을 붙인다. 서버는 처음 4주 동안 알림만 쓰기를 권한다.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
source=$here/pfw-av profile=server server='' ca='' token_file='' extra=()
data=/var/lib/pfw-av exe=/usr/local/sbin/pfw-av unit=/etc/systemd/system/pfw-av.service

die() { echo "오류: $*" >&2; exit 1; }
while (($#)); do
    case $1 in
        --quarantine) extra+=(--quarantine); shift; continue ;;
        --source|--profile|--server|--ca|--token-file|--folder) [[ $# -ge 2 ]] || die "$1 값이 없습니다" ;;
        *) die "모르는 옵션입니다: $1" ;;
    esac
    case $1 in
        --source) source=$2 ;;
        --profile) profile=$2 ;;
        --server) server=$2 ;;
        --ca) ca=$2 ;;
        --token-file) token_file=$2 ;;
        --folder) extra+=(--folder "$2") ;;
    esac
    shift 2
done

[[ $EUID -eq 0 ]] || die "sudo로 실행하세요"
[[ -d /run/systemd/system ]] || die "systemd가 없는 환경입니다"
[[ -f $source ]] || die "프로그램이 없습니다: $source"

install -d -m 0700 -o root -g root "$data"
# 실행 중인 파일은 덮어쓸 수 없으므로 옆에 쓴 뒤 바꿔치기한다.
install -m 0755 -o root -g root "$source" "$exe.new"
mv -f "$exe.new" "$exe"

if [[ -n $server ]]; then
    connect=(--data-dir "$data" connect "$server")
    if [[ -n $ca ]]; then
        install -m 0600 "$ca" "$data/ems-ca.pem"
        connect+=(--ca "$data/ems-ca.pem")
    fi
    if [[ -n $token_file ]]; then
        "$exe" "${connect[@]}" < "$token_file"
    else
        read -rsp '관제 화면에서 받은 에이전트 토큰: ' token; echo
        "$exe" "${connect[@]}" <<< "$token"
    fi
fi
"$exe" --data-dir "$data" protect --profile "$profile" "${extra[@]}"

install -m 0644 "$here/pfw-av.service" "$unit"
systemctl daemon-reload
systemctl enable --quiet pfw-av
systemctl restart pfw-av
sleep 3
systemctl is-active --quiet pfw-av || { journalctl -u pfw-av -n 20 --no-pager >&2; die "서비스가 시작되지 않았습니다"; }
echo "설치했습니다. 상태 확인: systemctl status pfw-av"
