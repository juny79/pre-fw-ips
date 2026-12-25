#!/bin/bash
# 보안 게이트웨이를 설치하거나 새 버전으로 바꾼다. 전용 Linux 장비에서만 실행한다.
#   sudo ./install.sh config.json ems-ca.pem
# 설치하는 순간 허용되지 않은 통신이 모두 끊긴다. 콘솔(모니터와 키보드)로 접속한 상태에서 실행한다.
set -euo pipefail

die() { echo "오류: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
[[ $# -eq 2 ]] || die "사용법: sudo ./install.sh config.json ems-ca.pem"
[[ $EUID -eq 0 ]] || die "sudo로 실행하세요"
[[ -d /run/systemd/system ]] || die "systemd가 없는 환경입니다"
command -v nft >/dev/null || die "nftables가 없습니다: apt install nftables"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10 이상이 필요합니다"
# 다른 방화벽 관리 프로그램은 우리 규칙을 지우거나 충돌한다.
for other in ufw firewalld docker; do
    ! systemctl is-active --quiet "$other" || die "$other 이(가) 실행 중입니다. 게이트웨이는 전용 장비에 설치하세요"
done

# 설정이 잘못됐으면 아무것도 바꾸지 않고 끝낸다.
python3 -I "$here/pfw_gateway.py" --config "$1" check >/dev/null
for name in $(python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c["wan_interface"], *(z["interface"] for z in c["zones"].values()))' "$1"); do
    [[ -e /sys/class/net/$name ]] || die "랜 포트가 없습니다: $name"
done

install -d -m 0700 /etc/pfw-gateway
install -d -m 0755 /usr/local/lib/pfw-gateway
install -m 0600 "$2" /etc/pfw-gateway/ems-ca.pem
install -m 0600 "$1" /etc/pfw-gateway/config.json
install -m 0755 "$here/pfw_gateway.py" /usr/local/lib/pfw-gateway/pfw_gateway.py
install -m 0644 "$here/pfw-gateway.service" /etc/systemd/system/pfw-gateway.service
systemctl daemon-reload
systemctl enable --quiet pfw-gateway
systemctl restart pfw-gateway
sleep 2
systemctl is-active --quiet pfw-gateway || { journalctl -u pfw-gateway -n 20 --no-pager >&2; die "서비스가 시작되지 않았습니다"; }
echo "설치했습니다. 동작 확인: journalctl -u pfw-gateway -f"
