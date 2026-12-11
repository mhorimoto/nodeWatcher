#!/bin/bash
# nodewatch インストールスクリプト (AlmaLinux 9)  root で実行
set -euo pipefail
cd "$(dirname "$0")"

PORT=$(awk -F= '/^\[beacon\]/{b=1;next} /^\[/{b=0} b&&$1~/^ *port *$/{gsub(/[ ;].*/,"",$2);print $2}' nodewatch.conf | head -1)
PORT=${PORT:-9999}

echo "== fping を導入 (EPEL)"
dnf -y install epel-release
dnf -y install fping python3

echo "== 専用ユーザ作成"
id nodewatch >/dev/null 2>&1 || useradd --system --no-create-home --shell /sbin/nologin nodewatch

echo "== ファイル配置"
install -d -m 755 /opt/nodewatch
install -m 755 nodewatch.py nodewatch-beacon.py /opt/nodewatch/
install -d -m 750 -g nodewatch /usr/local/etc/nodewatch
if [ ! -f /usr/local/etc/nodewatch/nodewatch.conf ]; then
    install -m 640 -g nodewatch nodewatch.conf /usr/local/etc/nodewatch/nodewatch.conf
else
    echo "   既存の /usr/local/etc/nodewatch/nodewatch.conf は上書きしません"
fi
install -m 644 nodewatch.service /etc/systemd/system/nodewatch.service
systemctl daemon-reload

echo "== firewalld: ビーコン用 UDP/${PORT} を開放"
if systemctl is-active -q firewalld; then
    firewall-cmd --permanent --add-port="${PORT}/udp"
    firewall-cmd --reload
fi

cat <<EOF

インストール完了。次の手順:
  1) vi /usr/local/etc/nodewatch/nodewatch.conf        監視対象とメール設定を編集
  2) /opt/nodewatch/nodewatch.py --check-config
  3) /opt/nodewatch/nodewatch.py --test-mail  テストメール
  4) systemctl enable --now nodewatch
  5) journalctl -u nodewatch -f               ログ確認
     /opt/nodewatch/nodewatch.py --status     状態確認
EOF
