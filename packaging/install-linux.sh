#!/usr/bin/env bash
# Linux へ導入（root）。cargo build --release 済みの前提（版が違えば止める）。
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "root で実行してください"; exit 1; }
# shellcheck source=packaging/build-check.sh
. packaging/build-check.sh
check_build_version . || exit 1
install -d -m 0755 /etc/kanmon /etc/kanmon/detections
install -d -m 0750 /var/lib/kanmon /var/log/kanmon
install -m 0755 target/release/kanmond /usr/local/sbin/kanmond
install -m 0755 target/release/kanmonctl /usr/local/bin/kanmonctl
install -m 0755 target/release/kanmon-guard /usr/local/sbin/kanmon-guard
install -o root -g root -m 0644 detections/*.yaml /etc/kanmon/detections/
[ -f /etc/kanmon/kanmon.toml ] || install -o root -g root -m 0644 packaging/kanmon.toml /etc/kanmon/kanmon.toml
[ -f /etc/kanmon/blocklist.txt ] || install -o root -g root -m 0644 /dev/null /etc/kanmon/blocklist.txt
install -m 0644 packaging/kanmond.service /etc/systemd/system/kanmond.service
# kanmon guard（npm・PyPI の代理、v0.5.10）は権限なしの専用ユーザーで動かす
id kanmon-guard >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin kanmon-guard
install -m 0644 packaging/kanmon-guard.service /etc/systemd/system/kanmon-guard.service
systemctl daemon-reload
systemctl enable --now kanmond
systemctl enable --now kanmon-guard
echo "導入完了。確認: journalctl -u kanmond -f / kanmonctl tail -f"
echo "kanmon guard（127.0.0.1:18873）を使うには：kanmonctl guard setup（sudo なしで）"
