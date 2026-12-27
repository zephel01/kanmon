#!/usr/bin/env bash
# macOS へ導入（sudo）。cargo build --release 済みの前提（版が違えば止める）。
# 旧名 netmon が入っている場合は、設定・拒否リスト・DB（学習期間とベースライン）を引き継ぎ、
# 旧デーモンを止めて旧バイナリと plist を外す。旧データと旧ログは消さずに残す。
set -euo pipefail
# 途中で止まったときに、どこで止まったかを出す（set -e で黙って終わらないように）
trap 'echo "エラー: install-macos.sh の $LINENO 行目で止まりました（終了コード $?）" >&2' ERR
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "sudo で実行してください"; exit 1; }
# shellcheck source=packaging/build-check.sh
. packaging/build-check.sh
check_build_version . || exit 1
# P はテスト用の接頭辞（通常は空）。例：KANMON_PREFIX=/tmp/macroot で疑似環境に入れる
P="${KANMON_PREFIX:-}"
# shellcheck source=packaging/launchd-lib.sh
. packaging/launchd-lib.sh
# 疑似環境（KANMON_PREFIX）のときは launchd に触らない
if [ -n "$P" ]; then launchd_stop() { :; }; launchd_start() { :; }; fi
B="$P/Library/Application Support/kanmon"
install -d -m 0755 "$B" "$B/etc" "$B/etc/detections" $P/Library/Logs/kanmon $P/usr/local/sbin $P/usr/local/bin

# ---- 旧 netmon からの移行
OLD="$P/Library/Application Support/netmon"
if [ -f $P/Library/LaunchDaemons/com.netmon.netmond.plist ] || [ -d "$OLD" ]; then
  echo "旧 netmon を検出。移行します"
  launchctl bootout system/com.netmon.netmond 2>/dev/null || true
  if [ -f "$OLD/etc/netmon.toml" ] && [ ! -f "$B/etc/kanmon.toml" ]; then
    sed -e 's#Application Support/netmon#Application Support/kanmon#g' -e 's#Logs/netmon#Logs/kanmon#g' \
        -e 's#/etc/netmon#/etc/kanmon#g' -e 's#/var/lib/netmon#/var/lib/kanmon#g' -e 's#/var/log/netmon#/var/log/kanmon#g' \
        "$OLD/etc/netmon.toml" > "$B/etc/kanmon.toml"
    chown root:wheel "$B/etc/kanmon.toml"; chmod 0644 "$B/etc/kanmon.toml"
    echo "  設定を引き継ぎ: kanmon.toml"
  fi
  for f in blocklist.txt rules.json; do
    if [ -f "$OLD/etc/$f" ] && [ ! -f "$B/etc/$f" ]; then
      install -o root -g wheel -m 0644 "$OLD/etc/$f" "$B/etc/$f"; echo "  引き継ぎ: $f"
    fi
  done
  if [ -f "$OLD/netmon.db" ] && [ ! -f "$B/kanmon.db" ]; then
    for ext in "" -wal -shm; do
      [ -f "$OLD/netmon.db$ext" ] && cp -p "$OLD/netmon.db$ext" "$B/kanmon.db$ext"
    done
    echo "  DB を引き継ぎ（学習期間・ベースライン）"
  fi
  if [ -d "$OLD/feeds" ] && [ ! -d "$B/feeds" ]; then
    cp -Rp "$OLD/feeds" "$B/feeds"
  fi
  rm -f $P/Library/LaunchDaemons/com.netmon.netmond.plist $P/usr/local/sbin/netmond $P/usr/local/bin/netmonctl
  echo "  旧デーモン・旧バイナリを外しました。旧データは $OLD と $P/Library/Logs/netmon に残しています"
  echo "  （確認後に手動で削除: sudo rm -rf \"$OLD\" $P/Library/Logs/netmon）"
fi

# 動いている kanmond を止めきってから入れ替える
launchd_stop system com.kanmon.kanmond
install -m 0755 target/release/kanmond $P/usr/local/sbin/kanmond
install -m 0755 target/release/kanmonctl $P/usr/local/bin/kanmonctl
install -m 0755 target/release/kanmon-guard $P/usr/local/sbin/kanmon-guard
install -o root -g wheel -m 0644 detections/*.yaml "$B/etc/detections/"
[ -f "$B/etc/kanmon.toml" ] || install -o root -g wheel -m 0644 packaging/kanmon.toml "$B/etc/kanmon.toml"
[ -f "$B/etc/blocklist.txt" ] || install -o root -g wheel -m 0644 /dev/null "$B/etc/blocklist.txt"
install -o root -g wheel -m 0644 packaging/com.kanmon.kanmond.plist $P/Library/LaunchDaemons/com.kanmon.kanmond.plist
launchd_start system com.kanmon.kanmond $P/Library/LaunchDaemons/com.kanmon.kanmond.plist kanmond

# ---- kanmon guard（npm・PyPI の代理、v0.5.10）。専用ユーザー _kanmonguard で動かす
GU=_kanmonguard
echo "kanmon guard を入れます（専用ユーザー ${GU}）"
# 属性を確かめて、違っていれば設定する（前回の導入が途中で止まっても、やり直せば揃う）
ensure_attr() {
  local cur
  cur=$(dscl . -read "$1" "$2" 2>/dev/null | sed -n "s/^$2: //p")
  [ "$cur" = "$3" ] && return 0
  dscl . -create "$1" "$2" "$3" || echo "警告: $1 の $2 を設定できません" >&2
}
if [ -z "$P" ]; then
  if ! dscl . -read "/Users/$GU" >/dev/null 2>&1; then
    # 420〜499 で、ユーザーとグループの両方に空いている番号を使う（システム用の範囲）。一覧は 1 回だけ取る
    used=$( { dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } | awk '{print $2}' | sort -un)
    gid=""
    for id in $(seq 420 499); do
      if ! printf '%s\n' "$used" | grep -qx "$id"; then gid=$id; break; fi
    done
    [ -n "$gid" ] || { echo "_kanmonguard に使える番号がありません" >&2; exit 1; }
    dscl . -read "/Groups/$GU" >/dev/null 2>&1 || dscl . -create "/Groups/$GU" PrimaryGroupID "$gid"
    dscl . -create "/Users/$GU" UniqueID "$gid"
    echo "専用ユーザー ${GU}（${gid}）を作りました"
  fi
  uid=$(dscl . -read "/Users/$GU" UniqueID | awk '{print $2}')
  if ! dscl . -read "/Groups/$GU" PrimaryGroupID >/dev/null 2>&1; then
    dscl . -create "/Groups/$GU" PrimaryGroupID "$uid"
  fi
  gidv=$(dscl . -read "/Groups/$GU" PrimaryGroupID | awk '{print $2}')
  ensure_attr "/Users/$GU" PrimaryGroupID "$gidv"
  ensure_attr "/Users/$GU" UserShell /usr/bin/false
  ensure_attr "/Users/$GU" NFSHomeDirectory /var/empty
  ensure_attr "/Users/$GU" IsHidden 1
  ensure_attr "/Users/$GU" RealName kanmon-guard
  ensure_attr "/Groups/$GU" RealName kanmon-guard
  # パスワードは '*'（ログインできない）。読み出せないので毎回書く
  dscl . -create "/Users/$GU" Password '*' || echo "警告: $GU のパスワードを無効にできません" >&2
  echo "  ${GU}：uid ${uid}・gid ${gidv}・シェル $(dscl . -read "/Users/$GU" UserShell | awk '{print $2}')"
fi
install -d -m 0700 "$P/Library/Caches/kanmon-guard"
GL="$P/Library/Logs/kanmon/guard.log"
[ -f "$GL" ] || { : > "$GL"; chmod 0644 "$GL"; }
if [ -z "$P" ]; then chown "$GU:$GU" "$P/Library/Caches/kanmon-guard" "$GL"; fi
launchd_stop system com.kanmon.guard
install -o root -g wheel -m 0644 packaging/com.kanmon.guard.plist $P/Library/LaunchDaemons/com.kanmon.guard.plist
launchd_start system com.kanmon.guard $P/Library/LaunchDaemons/com.kanmon.guard.plist kanmon-guard
echo "kanmon guard を起動しました（127.0.0.1:18873）。使うには：kanmonctl guard setup（sudo なしで）"
echo "導入完了。確認: sudo tail -f $P/Library/Logs/kanmon/kanmond.log / sudo kanmonctl alerts --file $P/Library/Logs/kanmon/events.jsonl"
