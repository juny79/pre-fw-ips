#!/bin/bash
# 보안 게이트웨이를 설치하거나 새 버전으로 바꾼다. 전용 Linux 장비에서만 실행한다.
#   sudo ./install.sh config.json ems-ca.pem
# 설정에 ha가 있으면 keepalived로 이중화한다. 2대에서 각각 실행한다.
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
for other in firewalld docker; do
    ! systemctl is-active --quiet "$other" || die "$other 이(가) 실행 중입니다. 게이트웨이는 전용 장비에 설치하세요"
done
# ufw 서비스는 방화벽을 꺼도 active로 보이므로 실제 상태를 묻는다.
if command -v ufw >/dev/null && [[ $(LC_ALL=C ufw status) == "Status: active"* ]]; then
    die "ufw가 켜져 있습니다. 전용 장비가 맞으면 끄고 다시 실행하세요: ufw disable"
fi

# 설정이 잘못됐으면 아무것도 바꾸지 않고 끝낸다.
python3 -I "$here/pfw_gateway.py" --config "$1" check >/dev/null
for name in $(python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c["wan_interface"], *(z["interface"] for z in c["zones"].values()))' "$1"); do
    [[ -e /sys/class/net/$name ]] || die "랜 포트가 없습니다: $name"
done

vrrp=/etc/keepalived/keepalived.conf dropin=/etc/systemd/system/keepalived.service.d/pfw-gateway.conf
ours() { [[ -f $vrrp ]] && grep -q '^# pfw-gateway가 만든 파일' "$vrrp"; }
ha=$(python3 -I -c 'import json,sys; print("yes" if json.load(open(sys.argv[1])).get("ha") else "")' "$1")
if [[ $ha ]]; then
    command -v keepalived >/dev/null || die "keepalived가 없습니다: apt install keepalived"
    [[ ! -e $vrrp ]] || ours || die "다른 용도의 keepalived 설정이 있습니다: $vrrp"
    # 2대가 저마다 자기 주소를 가져야 대표 주소를 주고받을 수 있다.
    ip -j -4 addr | python3 -I -c '
import ipaddress, json, sys
config = json.load(open(sys.argv[1]))
ha = config["ha"]
own = {port["ifname"]: [ipaddress.ip_interface("%s/%s" % (a["local"], a["prefixlen"])) for a in port["addr_info"]]
       for port in json.load(sys.stdin) if port}
ports = {"wan": config["wan_interface"], **{n: z["interface"] for n, z in config["zones"].items()}}
for name, port in ports.items():
    vip = ipaddress.ip_address(ha["virtual_ips"][name])
    if not any(vip in a.network and vip != a.ip for a in own.get(port, [])):
        sys.exit("오류: %s에 대표 주소 %s와 같은 대역의 자기 주소가 없습니다" % (port, vip))
if ipaddress.ip_address(ha["address"]) not in [a.ip for a in own[ports["mgmt"]]]:
    sys.exit("오류: %s의 주소가 설정의 ha.address(%s)와 다릅니다" % (ports["mgmt"], ha["address"]))
' "$1"
fi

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

if [[ $ha ]]; then
    install -d -m 0755 "$(dirname "$vrrp")" "$(dirname "$dropin")"
    python3 -I /usr/local/lib/pfw-gateway/pfw_gateway.py keepalived > "$vrrp.new"
    keepalived --config-test --use-file "$vrrp.new" || { rm -f "$vrrp.new"; die "keepalived 설정 검사에 실패했습니다"; }
    mv -f "$vrrp.new" "$vrrp"
    install -m 0644 "$here/keepalived-dropin.conf" "$dropin"
    systemctl daemon-reload
    systemctl enable --quiet keepalived
    systemctl restart keepalived
    systemctl is-active --quiet keepalived || { journalctl -u keepalived -n 20 --no-pager >&2; die "keepalived가 시작되지 않았습니다"; }
elif ours; then
    systemctl disable --quiet --now keepalived
    rm -f "$vrrp" "$dropin"
    systemctl daemon-reload
fi
echo "설치했습니다. 동작 확인: journalctl -u pfw-gateway -f"
