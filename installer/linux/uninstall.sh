#!/bin/bash
# 백신 에이전트를 제거한다. 격리한 파일과 설정(/var/lib/pfw-av)은 남긴다.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "오류: sudo로 실행하세요" >&2; exit 1; }
if [[ -f /etc/systemd/system/pfw-av.service ]]; then
    systemctl disable --now pfw-av
    rm -f /etc/systemd/system/pfw-av.service
    systemctl daemon-reload
fi
rm -f /usr/local/sbin/pfw-av
echo "제거했습니다. 격리한 파일과 설정은 /var/lib/pfw-av에 남아 있습니다."
