#!/bin/bash
# 게이트웨이 설치 시험. 방화벽을 실제로 바꾸므로 버려도 되는 시험 장비에서만 실행한다.
# 가짜 랜 포트를 쓰고 관제 서버와 상대 게이트웨이는 없다. 통신 시험은 lab_test.py와 ha_lab_test.py가 한다.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
fail() { echo "실패: $1"; journalctl -u pfw-gateway -u keepalived -n 60 --no-pager; exit 1; }
wait_for() { for _ in $(seq 75); do ! eval "$1" || return 0; sleep 0.2; done; return 1; }
has_vip() { ip -4 -o addr show dev pfwm | grep ' 10.77.10.1/32 ' >/dev/null; }
installs() { bash "$here/install.sh" "$1" "$work/ca.pem"; }

for port in pfww:203.0.113.2 pfwm:10.77.10.2 pfws:10.77.20.2 pfwc:10.77.30.2; do
    ip link add "${port%%:*}" type dummy
    ip addr add "${port#*:}/24" dev "${port%%:*}"
    ip link set "${port%%:*}" up
done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=test -keyout /dev/null -out "$work/ca.pem" 2>/dev/null
python3 - "$work" <<'PY'
import json, sys
single = {"ems_url": "https://10.77.10.5:8090", "ca_file": "/etc/pfw-gateway/ems-ca.pem", "token": "t" * 43,
          "wan_interface": "pfww", "admin_ips": [],
          "zones": {"mgmt": {"interface": "pfwm", "network": "10.77.10.0/24"},
                    "server": {"interface": "pfws", "network": "10.77.20.0/24"},
                    "client": {"interface": "pfwc", "network": "10.77.30.0/24"}}}
ha = {"address": "10.77.10.2", "peer": "10.77.10.3",
      "virtual_ips": {"wan": "203.0.113.1", "mgmt": "10.77.10.1", "server": "10.77.20.1", "client": "10.77.30.1"}}
for name, config in {"single": single, "pair": {**single, "ha": ha},
                     "wrong": {**single, "ha": {**ha, "address": "10.77.10.4"}}}.items():
    with open(f"{sys.argv[1]}/{name}.json", "w") as f:
        json.dump(config, f)
PY

installs "$work/single.json"
nft list table inet pfw | grep 'policy drop' >/dev/null || fail "차단 규칙이 없음"
[[ ! -e /etc/keepalived/keepalived.conf ]] || fail "한 대 구성인데 keepalived 설정이 생김"
! installs "$work/wrong.json" || fail "자기 주소가 틀린 설정을 받아들임"

installs "$work/pair.json"
wait_for has_vip || fail "상대가 없는데 대표 주소를 맡지 않음"
# 관제 서버가 없으므로 상태 확인은 1로 끝나야 정상이다. 실행 자체가 거부되면 이 기록이 남지 않는다.
wait_for 'journalctl -u keepalived --no-pager | grep "pfw_healthy.*exited with status 1" >/dev/null' || fail "상태 확인 명령이 실행되지 않음"
systemctl stop pfw-gateway
wait_for '! has_vip' || fail "게이트웨이 서비스를 멈춰도 대표 주소를 놓지 않음"
systemctl start keepalived
systemctl is-active --quiet pfw-gateway || fail "차단 규칙 없이 keepalived만 시작됨"
wait_for has_vip || fail "다시 시작한 뒤 대표 주소를 맡지 않음"
installs "$work/pair.json"   # 다시 설치(업데이트)
wait_for has_vip || fail "다시 설치한 뒤 대표 주소를 맡지 않음"

installs "$work/single.json"
[[ ! -e /etc/keepalived/keepalived.conf ]] || fail "한 대 구성으로 되돌아가지 않음"
! systemctl is-active --quiet keepalived || fail "한 대 구성인데 keepalived가 켜져 있음"

systemctl disable --now pfw-gateway
nft delete table inet pfw
rm -r "$work"
echo "게이트웨이 설치 시험 통과"
