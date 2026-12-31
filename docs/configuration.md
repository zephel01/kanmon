# 設定・CLI・許可ルール

## 設定ファイル
| OS | パス |
|---|---|
| Linux | `/etc/kanmon/kanmon.toml` |
| macOS | `/Library/Application Support/kanmon/etc/kanmon.toml` |

すべての項目に既定値があります。全項目の説明は [packaging/kanmon.toml](../packaging/kanmon.toml) を見てください。よく変える項目は次のとおりです。

| 項目 | 既定値 | 内容 |
|---|---|---|
| `mode` / `learning_days` | `learning` / 7 | 導入直後の学習期間。この間はベースラインを作り、warn 以上だけを通知する |
| `interval_ms` | 500 | 収集の間隔。短くすると短命な接続を拾いやすくなるが、CPU を使う |
| `[notify] alert_level` | `warn` | このレベル以上を「閉じるまで残る警告」にする |
| `[notify] ntfy_url` / `ntfy_topic` | 空 | ntfy で外部にも通知する（情報のみ。遠隔から許可する機能はない） |
| `[[notify.webhooks]]` `url` / `format` / `min_level` / `include_host` / `token` | なし / `json` / `notify.min_level` / false / 空 | Webhook で外部に通知する（複数書ける）。`format` は `json`（汎用。`{"source":"kanmon","level","title","body","time"}`）・`slack`・`discord`。URL は https のみ（ループバックだけは http 可）。ホスト名は `include_host = true` のときだけ入れる。Slack は `<` `>` `&` を逃がし、Discord は一斉通知（@everyone 等）を無効にして送る（本文にはプロセス名・ドメインなど外から来た文字列が入るため）。ログに URL を出すときはパスを伏せる。`token` は `json` の受け口に `Authorization: Bearer` で付ける |
| `[notify] heartbeat_url` | 空 | 死活監視の push URL（healthchecks.io・Uptime Kuma 等）。kanmon が止められたことを外側で検知させる |
| `local_blocklists` | `blocklist.txt` | 改行区切りの拒否リスト（IP・CIDR・ドメイン） |
| `[[feeds]]` | Feodo・Spamhaus DROP | 脅威インテルのフィード。https のみ、日次で更新 |
| `status_socket` | macOS `/var/run/kanmond.sock`、Linux `/run/kanmon/kanmond.sock` | 状態ソケット（読み取り専用）。メニューバーアプリが使う。空文字で無効 |
| `status_allowed_uids` | 空 | 状態ソケットへの接続を追加で許す uid。root とログイン中のユーザーは常に許可 |
| `[notify] defer_to_app` | true | メニューバーアプリが動いている間は、ダイアログとバナーをアプリに任せる（ntfy は送る） |
| `[dns] enabled` | true | DNS 応答と TLS の SNI を受け身で読み、宛先にドメイン名を付ける。DNS の設定は変えない。libpcap が必要 |
| `[dns] interfaces` | 空（自動） | 読むインターフェース。Linux は `any`、macOS は稼働中の全インターフェース（lo0・en*・utun*。60 秒ごとに増えたものを足す） |
| `[dns] hosts_path` / `resolv_conf` | `/etc/hosts` / `/etc/resolv.conf` 等 | hosts と DNS サーバー設定の監視対象（macOS の DNS サーバーは `scutil --dns` で読む） |
| `[dns] check_interval_s` | 60 | hosts・DNS サーバー設定を確かめる間隔 |
| `[dns] crosscheck` / `doh_url` | true / Cloudflare | 監視リストのドメインを DoH で引き直して照合する。外へ問い合わせるのは監視リストのドメインだけで、同じドメインは 30 分に 1 回まで。https のみ |
| `[dns] watch_domains` | パッケージ配布元・GitHub・AI ベンダー等 | 書き換え・食い違いを重く見るドメイン（サブドメインも含む） |
| `[volume] interval_s` / `window_s` / `min_report_kb` | 10 / 600 / 1024 | 送信量を読む間隔、合計する窓（秒）、報告する最小量（KB）。macOS は nettop、Linux は sock_diag で読む |
| `[persistence] roots` / `interval_s` / `max_depth` / `system` | `["~/kanmon-work"]` / 3600 / 6 / true | 居座りの走査。`~/` はログイン中のユーザーのホーム。`node_modules` 等は潜らない。初回は基準の記録だけで、以後は追加・変更をイベントにする。`system` はシステム全体の自動起動とシステムの Python も見る |
| `[persistence] watch_s` / `recent_window_s` | 60 / 86400 | site-packages の更新時刻を見る間隔（変わったら走査し直す。0 で無効）/ 仕掛けが増えてから通信と結び付けて見る期間 |
| `[jsonl] rotate` / `keep_days` / `compress` | `daily` / 14 / true（`sudo kanmonctl logs keep --events 30` で変えられる） | `daily` は日付が変わると `events.YYYY-MM-DD.jsonl` に切り替え、`keep_days` 日残す（同じ日に `max_mb` を超えたら番号付き）。`compress` なら前の日のファイルを `events.YYYY-MM-DD.jsonl.gz` にする（`kanmonctl alerts`・`replay` はそのまま読める。`zcat` でも読める）。`size` にすると `events.jsonl.1` … `.keep` のサイズごと（圧縮しない）。v0.5.5 までの既定は `size` / 30 |
| `[log] path` / `keep_days` / `compress` | macOS `/Library/Logs/kanmon/kanmond.log`、Linux 空（journald） / 14 / true | kanmond の動作ログ。日付が変わると `kanmond.YYYY-MM-DD.log` に切り替え（`compress` なら `.log.gz`）、`keep_days` 日残す |
| `[mal] enabled` / `url` / `refresh_hours` | true / kanmon-data の Release「mal-data」/ 24 | 既知の悪性パッケージの一覧（OpenSSF Malicious Packages。v0.5.14 から既定は `mal2.kmal.gz` で npm・PyPI・RubyGems・Go・crates.io・Packagist。取れなければ npm・PyPI だけの `mal.kmal.gz`）を毎日取る。`.sha256` を先に取り、変わっていれば本体と署名（`.minisig`）を取って確かめる。作成時刻が手元より古いもの（巻き戻し）は使わない。kanmond 自身は読まず、`kanmonctl inspect`・`kanmonctl mal` が読む |
| `[guard] enabled` | false | kanmon guard（手元のレジストリの代理）を使う前提で見張る：npm・pip がレジストリへ直接つないだら G1、`~/.npmrc`・pip.conf の取得先が guard 以外に変わったら G2。`kanmonctl guard setup` の後に true にする（v0.5.10） |
| `[guard] socket` / `user` / `allowed_uids` / `port` | macOS `/var/run/kanmond.guard.sock`・Linux `/run/kanmon/guard.sock` / macOS `_kanmonguard`・Linux `kanmon-guard` / [] / 18873 | guard の判定を受けるソケット（空文字で無効）。受けるのは `user` と root と `allowed_uids` からの接続だけ。`port` は guard の待ち受けで、判定の送信元ポートから頼んだプロセスを引くのに使う。guard 本体の設定（クールダウン等）は起動引数（[docs/guard.md](guard.md)） |
| `[guard] seen_days` | 180 | guard が通した版を記録しておく日数（最後に通してから。v0.5.16）。悪性の一覧が更新されるたびに照合し直し、後から悪性と分かった版を G6 で知らせる。記録は `data_dir/guard-seen.json`（上限 5 万件、古いものから消す）（[docs/guard.md](guard.md)） |
| `[model] enabled` / `auditor` / `roots` | true / 自動 / [] | ローカル LLM のモデルの検査（v0.5.11）。Hugging Face のキャッシュ・Ollama・LM Studio・llama.cpp と `roots` を見張り、新しい GGUF をファイルの持ち主のユーザーで hf-model-audit に調べさせる。`auditor` が空なら持ち主の `~/.local/bin`・`/opt/homebrew/bin`・`/usr/local/bin`・`/usr/bin` から探す（[docs/model.md](model.md)） |
| `[lock] enabled` / `roots` / `extra_registries` | true / [] / [] | ロックファイルの照合（v0.5.12）。`roots`（空なら `[persistence] roots`）の下のロックファイルを、固定された版について悪性の一覧と照合する。`extra_registries` は L2 から外す社内のレジストリのホスト（[docs/lockfile.md](lockfile.md)） |
| `[lock] interval_s` / `settle_s` / `max_depth` | 600 / 30 / 6 | 場所をたどる間隔、最後の更新から読むまでの時間、たどる深さ。悪性の一覧の更新は 30 秒ごとに確かめる |
| `[model] interval_s` / `settle_s` / `tail_limit` / `timeout_s` / `rescan_days` / `alert_days` | 300 / 120 / "512M" / 900 / 7 / 7 | 置き場を見る間隔、書き込みが落ち着いたとみなす時間、hf-model-audit の `--tail-limit`、1 件の上限、調べ直す間隔（日）、M4・M5 の前提の長さ（日） |
| `[mal] dir` / `file` / `pubkey` | macOS `/Library/Application Support/kanmon/mal`、Linux `/var/cache/kanmon/mal` / 空 / 埋め込み | 置き場所（誰でも読める）/ 手元のファイルを使うとき（`<file>.minisig` も要る。書くと取得しない）/ 署名の公開鍵（minisign、base64）。署名の無い・合わない一覧は使わない |
| `[dns] private_ok_suffixes` | 空 | プライベート IP に解決されても知らせない接尾辞（社内ドメイン等）。`.local`・`.test`・`ts.net` 等は最初から対象外 |

## 更新・起動・停止
### 更新（macOS）
```bash
cd ~/works/security/kanmon && git pull
cargo build --release
sudo packaging/install-macos.sh             # kanmond を入れ替えて再起動（設定ファイルは残す）
macos/build-app.sh && macos/install-app.sh  # Kanmon.app を入れ替えて再起動（sudo 不要）
```
Linux は `sudo packaging/install-linux.sh`。どちらも、動いている古い方を止めてから新しい方を起動します。検知ルール（YAML）だけを変えたときは再起動は要りません（5 秒以内に読み直します）。

### kanmond（デーモン）
| 操作 | macOS | Linux |
|---|---|---|
| 状態 | `sudo launchctl print system/com.kanmon.kanmond \| grep -E "state\|pid"` | `systemctl status kanmond` |
| 再起動 | `sudo launchctl kickstart -k system/com.kanmon.kanmond` | `sudo systemctl restart kanmond` |
| 停止 | `sudo launchctl bootout system/com.kanmon.kanmond` | `sudo systemctl stop kanmond` |
| 起動 | `sudo launchctl bootstrap system /Library/LaunchDaemons/com.kanmon.kanmond.plist` | `sudo systemctl start kanmond` |
| ログ | `/Library/Logs/kanmon/kanmond.log`（前の日は `kanmond.YYYY-MM-DD.log`。起動直後の失敗は `kanmond.stderr.log`） | `journalctl -u kanmond` |

### うまく起動しないとき（macOS）
- メニューが「kanmond が応答しません」：`pgrep -lx kanmond` でプロセスを確認。無ければ `sudo launchctl print system/com.kanmon.kanmond` で登録を確認する
- `Bootstrap failed: 5: Input/output error`：すでに登録済みのことが多い。`sudo launchctl kickstart -k system/com.kanmon.kanmond` で再起動する。登録されていないのにこのエラーになる場合は、システム設定 → 一般 → ログイン項目と機能拡張 で、バックグラウンドでの実行が許可されているかを見る
- 起動直後に落ちる：`/Library/Logs/kanmon/kanmond.stderr.log` を見る

### Kanmon.app（メニューバー、macOS）
| 操作 | コマンド |
|---|---|
| 起動 | `open /Applications/Kanmon.app` |
| 終了 | メニューの「終了」（ログイン時の自動起動は残る） |
| 自動起動をやめる | `launchctl bootout gui/$(id -u)/com.kanmon.bar` |

## CLI（kanmonctl）
| コマンド | 用途 |
|---|---|
| `kanmonctl alerts [--hours 24]` | 直近の警告を、理由の説明付きで表示（見逃した通知の確認） |
| `kanmonctl tail -f --min-level notice` | イベントを流しながら見る |
| `kanmonctl status` | 直近のレベル別件数と、スコア上位のイベント |
| `kanmonctl beacon --min 0.5` | ビーコン（周期的な通信）の候補 |
| `kanmonctl check --detections DIR [--extra FILE]` | 検知ルールの検証 |
| `kanmonctl replay --events FILE --detections DIR [--only ID]` | 過去ログに検知ルールを当て直す |
| `kanmonctl inspect <pypi:名前==版 \| npm:名前@版> --detections DIR [--base 版] [--json] [--all] [--mal-file F]` / `kanmonctl inspect --file F [--base-file F] [--eco pypi\|npm] --detections DIR` | パッケージの更新差分を調べて点数を付ける（[docs/inspect.md](inspect.md)）。コードは実行も展開もしない。終了コード 0 / 2（warn）/ 3（critical）/ 1（エラー）。`sudo` 不要 |
| `kanmonctl mal check <npm:名前@版 \| pypi:名前==版>… [--file F] [--pubkey K]` / `kanmonctl mal status` | 既知の悪性パッケージの一覧（kanmond が毎日取得）と照合する。ネットワークに出ない。一覧は署名を確かめてから読む。終了コード 0（当たり無し）/ 3（当たりあり）/ 1（エラー）。`sudo` 不要 |
| `kanmonctl web [--port 0] [--no-open] [--idle-exit 秒]` | 履歴とプロセスのつながりをブラウザで見る（127.0.0.1 だけ。読み取り専用）。`sudo` 不要 |
| `kanmonctl guard setup [--npm-only\|--pip-only] [--dry-run]` / `remove` / `status` | 自分の `~/.npmrc`・pip.conf を kanmon guard に向ける（前のファイルは `*.kanmon-guard.bak` に控える）/ 外して前の値に戻す / guard の状態と自分の設定。`sudo` なしで（v0.5.10） |
| `sudo kanmonctl guard pause <15m\|1h>` / `sudo kanmonctl guard resume` | 一時的な素通し（最長 60 分。公開直後の版・確かめられないものも通す。悪性の一覧とハッシュは見続ける）/ 終える。root だけ |
| `kanmonctl try [--then-install] [--json] [--keep] [--runtime auto\|docker\|podman] [--timeout 300] [--memory 2g] [--cpus 2] <npm install 名前… \| npm ci \| pip install … \| uv sync>` | 導入を、ネットワークを切ったコンテナで一度試す（終了コード 0 = OK、2 = 要確認、3 = 危険、1 = エラー。[docs/try.md](try.md)、v0.5.13） |
| `kanmonctl lock check <file\|dir>… [--json] [--extra-registry HOST]` / `sudo kanmonctl lock list` | ロックファイルを悪性の一覧と照合する（終了コード 0 = 問題なし、3 = 悪性あり、2 = 通常以外の取得元、1 = エラー。ネットワークに出ない）/ kanmond が照合したロックファイルと結果（v0.5.12） |
| `kanmonctl model check <path\|owner/name> [--json]` / `sudo kanmonctl model list` | hf-model-audit でモデルを調べる（手元のファイルは `gguf`、Hugging Face のリポジトリは入れる前の `repo`）/ kanmond が調べたモデルと判定（v0.5.11） |
| `sudo kanmonctl logs status` / `sudo kanmonctl logs keep [--events 日数] [--log 日数] [--db 日数] [--daily] [--no-restart]` | ログを残す期間を見る（設定・いちばん古い日付・本数・合計・1 日あたりの量と見積もり）/ 変える（設定ファイルの該当の値だけを書き換え、元を `kanmon.toml.bak-日時` に残し、kanmond を再起動。1〜3650 日。`rotate = "size"` の環境は `--daily` で日付ごとに。短くした分は次の切り替えで消える）（v0.5.23） |
| `kanmonctl agents [--hours 168] [--since 日時] [--until 日時] [--agent 名前]` | AI エージェントのハーネスごとに、宛先を分類して接続の回数と送った量を出す（[docs/agents.md](agents.md)、v0.5.22） |
| `kanmonctl scan [--root DIR] [--system] [--risky] [--kind KIND] [--json]` | 居座りの走査（Claude Code のフック、VS Code の folderOpen、`.pth`、Git のフック、自動起動等）。読むだけ。既定は `~/kanmon-work`。`--kind pth_exec` で Python の起動のたびに動く `.pth` の import 行だけを、システムの Python も含めて一覧にする（読み込むモジュール名つき）。`sudo` 不要 |

ログは root 専用なので、通常は `sudo` を付けて実行します。netmon 時代のログ（`netmon.*` 欄）も自動で読み替えます。

## 許可・拒否ルール（rules.json）
設定ディレクトリの `rules.json` に配列で書きます。v0.1 は通信を止めないので、一致したときの扱いは次のとおりです。

| action | 扱い |
|---|---|
| `allow` | 通知を抑える |
| `deny` | `would_deny` として、最低でも warn で通知する |

脅威インテルに一致した通信は、allow より優先します。

```json
[{"id":"vscode-github","action":"allow","direction":"outbound",
  "process":{"match":"signature","team_id":"UBF8T346G9","signing_id":"com.microsoft.VSCode"},
  "remote":{"cidrs":["140.82.112.0/20"],"ports":[443],"protocol":"tcp"}}]
```
- `process.match` に指定できるもの：`signature` / `package` / `hash` / `path` / `any`
- 複数のルールに一致した場合は、具体的なルールを優先します（プロセス指定 ＞ 宛先指定 ＞ ポート指定）。同じ具体度なら deny を優先します。
- 有効期限を付けられます：`"lifetime":{"kind":"until","until":"2026-12-31T00:00:00+09:00"}`

## メニューバーアプリ（macOS）
```bash
macos/build-app.sh      # macos/build/Kanmon.app を作る（仮の署名）
macos/install-app.sh    # /Applications に置き、ログイン時に自動起動（sudo 不要）
```
- 3 秒ごとに状態ソケットを読み、アイコンの色を変えます：緑＝正常、黄＝未読の notice、赤＝未読の warn / critical、灰＝kanmond に接続できない（停止させられた可能性）
- 新しい warn 以上の警告は、閉じるまで残る詳細ウィンドウで出します。メニューから直近 10 件を開けます
- 「既読にする」でアイコンを緑に戻します
- アプリが終わったときは、理由にかかわらず launchd が起動し直します（30 秒あけて）。メニューの「終了」は launchd の登録を外してから閉じるので、次のログインまで起動しません。ログインし直さずに戻すには `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.kanmon.bar.plist`
- Developer ID で署名するには `KANMON_SIGN_IDENTITY="Developer ID Application: …" macos/build-app.sh` を使います

## 保存先
| 種類 | Linux | macOS |
|---|---|---|
| イベント（JSONL、ECS 互換の項目名） | `/var/log/kanmon/events.jsonl` | `/Library/Logs/kanmon/events.jsonl` |
| DB（SQLite） | `/var/lib/kanmon/kanmon.db` | `/Library/Application Support/kanmon/kanmon.db` |
| デーモンのログ | `journalctl -u kanmond` | `/Library/Logs/kanmon/kanmond.log` |
