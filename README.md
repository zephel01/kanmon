<div align="center">

# kanmon（関門）

**新しい手口に自分で追いつける、macOS / Linux 向けのプロセス単位の通信監視ツール**

[![CI](https://github.com/zephel01/kanmon/actions/workflows/ci.yml/badge.svg)](https://github.com/zephel01/kanmon/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.5.14-blue)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)
![Rust](https://img.shields.io/badge/rust-1.88%2B-orange)

日本語 | [English](README.en.md)

</div>

---

関門（kanmon）は、関所のように「通るものを改める門」のことです。EDR やウイルス対策の置き換えではなく、それらが手薄になりやすい**通信の出入口**を見る役割です。
kanmon は端末から出入りする通信を 1 本ずつ調べて、次の 2 つを記録します。
- **どの実行ファイルが通信したか**：署名、パッケージ、ハッシュ、親プロセス
- **どこへ通信したか**

そのうえで、怪しい通信は**理由付きで**知らせます。判定ルールは YAML で書けるので、新しい手口が出てきても**再ビルドせずに**自分で対応できます。

<p align="center">
  <img src="docs/images/menubar.png" width="400" alt="Kanmon.app のメニュー：状態、学習期間、24 時間のレベル別件数、直近の警告">
  <br><sub>macOS のメニューバーアプリ（Kanmon.app）。行をクリックすると、理由付きの詳細を表示します</sub>
</p>

> [!NOTE]
> 今の版（v0.5）は、通信については**監視と通知だけ**で、遮断はまだしません。パッケージの取得だけは、kanmon guard を使うと入れる前に止められます（npm・pip。uv は試験的）。

## 特徴
- 🔍 **プロセス単位で見る**：通信ごとに、実行ファイル・署名（Apple / Developer ID / ad-hoc / 未署名）・所有パッケージ・SHA-256・親プロセスの列を記録します
- 🧩 **ルールは YAML**：書く → `kanmonctl replay` で過去ログに当てて確かめる → 置く、で反映されます。デーモンは 5 秒以内に読み直します
- 💬 **なぜ止めたかが分かる通知**：理由・点数・プロセス・宛先を全文で表示します。warn 以上は閉じるまで残ります。ntfy・Webhook（汎用 JSON・Slack・Discord）で外にも送れます
- 📡 **ビーコン検知**：C2 によくある「一定周期の通信」を統計で拾います。正規のクラウドを経由した C2 にも効きます
- 🪤 **居座りの検知**：Claude Code のフック、VS Code の自動実行タスク、`.pth`、Git のフック、自動起動など、開発ツールへの仕込みの追加・変更を知らせます（読むだけ）
- 📈 **いつもの形との違い**：プロセスごとに「いつも使う宛先・時間帯・起動する子・送信量」を覚え、形が安定しているのに違う動きをしたときに点数を付けます。毎日新しい宛先へ行くブラウザなどは対象にしないので、「初めての宛先」だけで判定するより誤検知が少なくなります
- 🛰️ **宛先の回線の種類**：宛先の AS を手元のデータで引き、クラウド・CDN・住宅用回線を見分けます。ブラウザ以外が住宅用回線（踏み台にされた PC など）へ直接つなぐ、名前を引かずに IP へ直結する、いつもと違う AS へつなぐ、といった形に点数を付けます。国は記録するだけで判定には使いません。データは週 1 回、[kanmon-data](https://github.com/zephel01/kanmon-data) から取ります（元データは iptoasn.com）
- ☠️ **既知の悪性パッケージとの照合**：OpenSSF Malicious Packages（npm・PyPI・RubyGems・Go・crates.io・Packagist）の一覧を毎日 kanmon-data から取り、署名を確かめて手元に置きます。`kanmonctl inspect` は一覧に載る版を取得もダウンロードもせずに critical にし、`kanmonctl mal check` で照合だけもできます。パッケージの名前を外に送りません
- 🚧 **入れる前に止める（kanmon guard）**：手元で動くレジストリの代理（127.0.0.1 だけ）に npm・pnpm・yarn・pip・uv（uv は試験的）・bundler・gem を向けると、既知の悪性パッケージと公開直後（既定 3 日）の版を、入れる前に止めます。確かめられないときも止めます。TLS は開かず、独自の証明書もシステム拡張も入れません。判定は手元で行い、誰が頼んだか（Claude Code・Codex の配下の npm 等）まで記録します。guard を通らずにレジストリへ直接つないだら知らせます。通した版は記録しておき、後から悪性の一覧に載ったら知らせます（`npx`・`uvx` のようにロックファイルが残らない取得も）
- 🧠 **ローカル LLM のモデルの検査**：Hugging Face のキャッシュ・Ollama・LM Studio に新しいモデルが増えたら、ファイルの持ち主のユーザーで [hf-model-audit](https://github.com/zephel01/hf-model-audit) に調べさせ、末尾に隠された実行ファイルやテンプレートに仕込まれた指示を知らせます。危険なモデルがある間は、モデルの実行環境やエージェントの配下の通信の点数を上げます
- 🧪 **試してから入れる（kanmonctl try）**：npm・pip・uv の導入を、ネットワークを切ったコンテナ（OrbStack・Docker・Podman）の中で一度試し、外への接続・認証情報の置き場（おとりの偽物を置く）の読み込み・通信のコマンド・導入時のスクリプトを記録して、危険 / 要確認 / OK を出します。OK なら同じロックファイルで手元に入れます
- 🔒 **ロックファイルの照合**：作業フォルダの package-lock・pnpm-lock・yarn.lock・uv.lock・poetry.lock・requirements.txt・Gemfile.lock・go.sum・Cargo.lock・composer.lock を見張り、固定された版を既知の悪性パッケージの一覧と照合します。一覧は毎日更新されるので、入れた時点では無害だった版が後から悪性と分かったときも知らせます。git や別のホストからの取得、guard の URL の残りも拾います。読むだけで、ネットワークにも出ません
- 🔬 **パッケージの更新の検査**：`kanmonctl inspect pypi:名前==版` で、前の版からの差分に盗む処理によく出る形（`.pth`・導入時のスクリプト・環境変数の収集・認証ファイル・隠した URL・ブロックチェーンの RPC 等）がないかを調べます。コードは実行も展開もしません
- 📦 **送信量の検知**：送った量を、開いているファイル（`.env`・`.git` の中身・GGUF 等）と宛先と合わせて判定します。モデルのアップロードのような正当な大量送信と、持ち出しを分けます
- 🛡️ **脅威インテル**：Feodo Tracker・Spamhaus DROP・ローカルの拒否リストと照合します
- 🖥️ **メニューバーアプリ（macOS）**：盾のアイコンの色で状態が分かります（緑＝正常、黄＝注意、赤＝警告、灰＝停止）。件数を押すとレベル別の一覧が開き、ルールで絞り込めます。警告は詳細ウィンドウで全文を表示します
- 🌐 **ブラウザで履歴を見る**：`kanmonctl web`（Mac はメニューの「ブラウザ」）で、警告の履歴（期間・レベル・ルール・文字列で絞り込み、日ごとの件数）、プロセスごとの通信相手、親子のプロセスの「つながり」（どの親から起動され、どこへつないだか）を見られます。このマシンの 127.0.0.1 だけで待ち受ける読み取り専用の画面です
- 🔒 **自分の身も守る**：root 所有でないルールは読みません。通知は引数で渡すので注入できません。外部の死活監視とも連携できます

## クイックスタート
Rust 1.88 以上が必要です。Linux では libpcap の開発用ファイルも必要です（Ubuntu：`sudo apt install libpcap-dev`）。

**macOS**
```bash
git clone https://github.com/zephel01/kanmon.git && cd kanmon
cargo build --release
sudo packaging/install-macos.sh
```

**Linux（systemd）**
```bash
git clone https://github.com/zephel01/kanmon.git && cd kanmon
cargo build --release
sudo packaging/install-linux.sh
```
更新するときも同じく `git pull` → `cargo build --release` → 導入スクリプトの順です。導入スクリプトは、ビルドした実行ファイルの版がリポジトリの版と違えば止まります（古いものを入れないため）。

設定ファイルは更新で上書きしません。v0.5.6 からログの既定は「日付ごとに 14 日、前の日は gzip」ですが、v0.5.5 までに入れた環境では設定に `rotate = "size"` が残っています。日付ごとにするには `sudo kanmonctl logs keep --daily --events 14` を実行します（設定の該当の値だけを書き換え、元を `kanmon.toml.bak-日時` に残して kanmond を再起動します。v0.5.23）。残す日数は `sudo kanmonctl logs status` で確かめ、`sudo kanmonctl logs keep --events 30 --log 30 --db 120` のように変えられます。

**Linux のパッケージ（.deb・.rpm）**
[リリース](https://github.com/zephel01/kanmon/releases)から取って入れます。自動では起動しないので、設定を見てから有効にします。
```bash
sudo apt install ./kanmon_0.5.14-1_amd64.deb        # Debian 12・Ubuntu 22.04 以降
sudo dnf install ./kanmon-0.5.14-1.x86_64.rpm       # Fedora・RHEL 9 系
sudo systemctl enable --now kanmond
```
`/usr/sbin/kanmond`・`/usr/bin/kanmonctl`・設定とルールは `/etc/kanmon`（書き換えた設定は更新で上書きしない）。

**メニューバーアプリ（macOS 13 以降）**
```bash
macos/build-app.sh && macos/install-app.sh   # sudo 不要。ログイン時に自動起動
```

警告を見るには次を実行します。
```bash
sudo kanmonctl alerts --file /Library/Logs/kanmon/events.jsonl   # macOS
sudo kanmonctl alerts                                            # Linux
```

導入直後の 7 日間は**学習期間**です。この間は普段の通信を覚え、warn 以上だけを通知します。

## 仕組み
```mermaid
flowchart LR
  subgraph ext["外のデータ（https のみ）"]
    TI["脅威インテル<br/>Feodo・Spamhaus DROP<br/>1 日ごと"]
    AS["AS のデータ<br/>kanmon-data の Release<br/>週 1 回・SHA-256 照合"]
    MP["悪性パッケージの一覧<br/>kanmon-data の Release<br/>毎日・署名を確認"]
  end
  subgraph collect["収集（kanmond、読むだけ）"]
    S["ソケット一覧<br/>Linux: /proc/net<br/>macOS: lsof"]
    P["プロセス識別<br/>署名・パッケージ<br/>SHA-256・親プロセス"]
    C["宛先の名前<br/>DNS 応答・TLS の SNI<br/>（libpcap）"]
    V["送信量と開いているファイル<br/>Linux: sock_diag<br/>macOS: nettop"]
    W["居座りの走査<br/>フック・folderOpen・.pth<br/>Git フック・自動起動"]
    G["DNS の改ざん<br/>hosts・DNS サーバー<br/>DoH＋証明書で照合"]
  end
  subgraph judge["判定（kanmon-core）"]
    F["事実の付与<br/>脅威インテル・AS と回線の種類<br/>DGA・ビーコン・初めての宛先"]
    B[("SQLite<br/>ベースライン<br/>いつもの形")]
    D["検知ルール<br/>detections/*.yaml"]
    R["許可/拒否ルール<br/>rules.json"]
  end
  S --> P --> F
  C --> F
  V --> F
  W --> F
  G --> F
  TI --> F
  AS --> F
  F <--> B
  F --> D --> O["点数 → レベル"]
  R --> O
  O --> N["通知<br/>ダイアログ / D-Bus / ntfy<br/>Webhook（JSON・Slack・Discord）"]
  O --> L["保存<br/>JSONL（ECS 互換・日付ごと gzip）/ SQLite"]
  O --> M["状態ソケット<br/>メニューバー / kanmonctl status"]
  L -. "kanmonctl replay" .-> D
  subgraph tool["手元で調べる（kanmonctl、sudo 不要）"]
    IN["inspect<br/>パッケージの更新の差分"]
    MC["mal check<br/>既知の悪性パッケージと照合"]
    LC["lock check<br/>ロックファイルの照合"]
    TR["try<br/>コンテナで試してから入れる"]
    WB["web<br/>履歴・プロセスのつながり<br/>127.0.0.1 だけ"]
  end
  MP --> MS[("一覧<br/>手元に保存<br/>6 エコシステム")]
  MS --> IN
  MS --> MC
  MS --> LC
  LF[("作業フォルダの<br/>ロックファイル<br/>10 形式")] -. "読むだけ・一覧の更新で照合し直す" .-> F
  MS --> F
  PM["npm・pip・uv"] --> GD["kanmon guard<br/>レジストリの代理<br/>127.0.0.1 だけ・専用ユーザー"]
  MS --> GD
  GD -- "判定と送信元ポート" --> F
  TR -- "取得は手元で・スクリプトは動かさない" --> PM
  TR --> CT["コンテナ<br/>ネットワークなし・おとり<br/>strace で記録"]
  MD[("モデルの置き場<br/>HF・Ollama・LM Studio")] -. "名前・大きさだけ" .-> F
  F -- "持ち主のユーザーで" --> HA["hf-model-audit<br/>（別のツール）"]
  D --> IN
  M --> WB
```
- kanmond は外のデータを https で取り、署名や SHA-256 を確かめてから使います。パッケージの名前や通信の記録を外に送ることはありません
- `kanmonctl inspect` は kanmond とは別に動き、PyPI・npm から取った差分を同じ検知ルールの書き方（`70-inspect.yaml`）で調べます。既知の悪性パッケージの一覧に載る版は、取得もダウンロードもせずに critical にします
- `kanmonctl web` は状態ソケットから履歴を受け取り、ブラウザに出します（読み取り専用）
- kanmon guard は kanmond とは別のプロセスで、権限なしの専用ユーザーで動きます。判定は kanmond に送り、kanmond が送信元ポートから頼んだプロセスと親子を引きます
- `kanmonctl try` は取得を手元で（guard を設定していれば guard 経由で）済ませ、導入時のスクリプトだけをネットワークを切ったコンテナの中で動かして記録します。コンテナの実行環境が無いときは動かしません
- 悪性の一覧は npm・PyPI・RubyGems・Go・crates.io・Packagist の 6 つです。知らないエコシステムの行は読み飛ばすので、一覧が広がっても古い kanmon は壊れません

## 検知ルールの例
```yaml
detections:
  - id: X1
    name: pkg_install_script_network
    points: 25
    description: パッケージ導入処理の配下から外部へ通信
    kinds: [connect]
    when:
      all:
        - { field: network.scope, op: eq, value: internet }
        - { field: process.parent_chain, op: in, value: [npm, pip, pip3, uv, cargo] }
        - { field: process.name, op: in, value: [sh, bash, curl, wget] }
```
同梱ルールは 137 件です。一般的な手口（S1〜S18）、開発者を狙う手口（D1〜D12：遠隔操作ソフト、トンネル、開発サーバーの公開、パッケージ導入時の通信、持ち出し先のサービス、AI CLI の非公式な宛先、ブロックチェーンの RPC など）、DNS の改ざん（N1〜N6：hosts の書き換え、DNS サーバーの変更、DoH での照合など）、送信量（V1〜V9）、居座り（P1〜P7・PW）、仕込みと送信の結び付け（C1・C2）、いつもの形との違い（A1〜A5）、宛先の回線の種類（R1・R2）、パッケージの更新の検査（I1〜I26・IC1〜IC6）、kanmon guard（G1〜G6・G1r・G1t・G1u・G3n）、AI エージェントのハーネス（H1〜H3）、CNAME での偽装（K1）、モデルの検査（M1〜M5）、ロックファイルの照合（L1〜L4）を含みます。書き方と、ルールから参照できるフィールドは [docs/detections.md](docs/detections.md) にあります。

## Python の起動の仕掛け（.pth）を確かめる
2026 年 11 月の agent-framework（PyPI）のように、`.pth` に 1 行足すだけで Python の起動のたびにコードが動きます。手元の `.pth` は次で一覧にできます（読むだけ）。
```bash
kanmonctl scan --root ~/works --kind pth_exec
```
`[読み込み: …]` に見覚えのないモジュール名があれば、その `.pth` を入れたパッケージ（`pip show -f <名前>`）を確かめてください。`_virtualenv`・`_distutils_hack`・`__editable__` 等はよくあるものです。

## パッケージの更新を入れる前に調べる
```bash
# 検知ルールの場所：macOS は "/Library/Application Support/kanmon/etc/detections"、Linux は /etc/kanmon/detections
kanmonctl inspect pypi:agent-framework==1.26.2 --detections /etc/kanmon/detections
kanmonctl inspect npm:keyv@6.0.0 --detections /etc/kanmon/detections
kanmonctl inspect --file ./pkg-1.1.whl --base-file ./pkg-1.0.whl --detections …   # 手元のファイル（ネットワークを使わない）

# 既知の悪性パッケージの一覧（OpenSSF Malicious Packages）との照合だけ（ネットワークに出ない）
kanmonctl mal check npm:名前@版 pypi:名前==版   # 終了コード 0 = 当たり無し、3 = 当たりあり
kanmonctl mal check gem:名前@版 go:モジュール@v版 cargo:名前@版 composer:vendor/名前@版
kanmonctl mal status                             # 件数・作成日時・署名の確認
```
指定した版と 1 つ前の版をレジストリ（PyPI・npm）から取り、ハッシュを照合してから、増えた部分だけを読みます。終了コードは warn で 2、critical で 3 なので、CI や更新の前の確認に使えます。一覧は kanmond が毎日取り、署名を確かめてから置きます（[docs/mal-data.md](docs/mal-data.md)）。1 つの特徴だけでは点数は低く、「勝手に動く仕掛け＋外への送り先」のような組み合わせで重くなります。詳しくは [docs/inspect.md](docs/inspect.md)。

## npm・pip・uv を入れる前に止める（kanmon guard）
```bash
kanmonctl guard setup            # 自分の ~/.npmrc と pip.conf を guard（127.0.0.1:18873）に向ける。sudo なしで
kanmonctl guard status           # 動いているか、一覧の件数、自分の設定
sudo kanmonctl guard pause 15m   # 急ぐときの一時的な素通し（最長 60 分。悪性の一覧とハッシュは見続ける）
kanmonctl guard remove           # 前の値に戻す
```
guard はパッケージ情報から止める版を消し、`latest` を残った版に付け替えます。ロックファイルで版が固定されていても、tarball・配布ファイルを渡す前にもう一度判定し、レジストリの記録したハッシュと照合します。ロックファイルの取得先は `registry.npmjs.org` のまま残ります。止めたもの（G3・G3m。レジストリに届かずに止めたものは軽い G3n）、悪性の版を外したもの（G5）、素通し（G4）は通知と履歴に出ます。kanmond の設定で `[guard] enabled = true` にすると、guard を通らずにレジストリへ直接つないだとき（G1）と、取得先の設定が変わったとき（G2）も知らせます。uv は `kanmonctl guard setup --uv` で対象にできます（v0.5.15、試験的。uv の proxy-index を使い、uv.lock には元の URL が残ります。uv 0.14 で確認）。pnpm は `~/.npmrc` で、yarn 2 以降は `kanmonctl guard setup --yarn` で tarball まで guard を通ります。bun と yarn 1 はパッケージ情報だけが guard を通ります（v0.5.18）。bundler と gem は `kanmonctl guard setup --bundler` で対象にできます（v0.5.19。Gemfile.lock には rubygems.org が残ります）。GitHub Actions のジョブでも、`uses: zephel01/kanmon/action/guard@<SHA>` を入れる手順の前に置くと同じように止め、止めたものをジョブの Summary に出します（v0.5.20、Linux のランナー）。詳しくは [docs/guard.md](docs/guard.md)。

## AI エージェント（Claude Code・Codex・Grok 等）の通信を見る
Claude Code・Codex・Grok Build・Gemini CLI と派生版（opencode・claude-code-router 等）が、どこへつなぎ、どれだけ送ったかを、宛先の分類（モデル・ログイン・更新・テレメトリ・同期・ストレージ）ごとに見ます（v0.5.22）。クラウドのストレージへ送ったら知らせ（H1）、モデル以外へ 10 分で 5MB 以上送ったら知らせます（H3）。テレメトリへの接続は記録だけです（H2）。
```bash
sudo kanmonctl agents                                       # 直近 7 日、ハーネスごと・分類ごと
sudo kanmonctl agents --since 2026-12-31T16:00:00+09:00     # テレメトリをオフにした後と比べる
```
見えるのは宛先の名前と量だけで、通信の中身や URL の道筋は見えません。`--apps` を付けると、AI のデスクトップアプリの本体も数え、CNAME の向き先も並べます。自社の名前で第三者の追跡・不正検知のサービスへ向く宛先（CNAME での偽装）は K1 で知らせます（v0.5.24）。詳しくは [docs/agents.md](docs/agents.md)。

## ローカル LLM のモデルを調べる
```bash
pipx install git+https://github.com/zephel01/hf-model-audit   # 検査は hf-model-audit が担う（別に入れる）
sudo kanmonctl model list                     # kanmond が調べたモデルと判定
kanmonctl model check bartowski/Qwen3-8B-GGUF # 入れる前に Hugging Face のリポジトリを調べる
```
kanmond はモデルの置き場の名前・大きさ・時刻だけを見て、中身は読みません。新しいモデルの書き込みが落ち着いたら、ファイルの持ち主のユーザーで hf-model-audit を呼び、CRITICAL なら M1、WARN なら M2 で知らせます。詳しくは [docs/model.md](docs/model.md)。

## 試してから入れる
```bash
kanmonctl try npm install left-pad            # ネットワークを切ったコンテナで試す（OrbStack・Docker・Podman が要る）
kanmonctl try uv sync                         # 今のフォルダの uv.lock を試す
kanmonctl try --then-install npm ci           # OK なら確認してから手元で入れる
```
取得は手元で（スクリプトを動かさずに）行い、導入だけをコンテナの中で動かします。外への接続・おとりの認証情報の読み込み・curl 等の起動・シェルの設定への書き込みがあれば危険、導入時のスクリプトが動けば要確認です。詳しくは [docs/try.md](docs/try.md)。

## ロックファイルを照合する
```bash
kanmonctl lock check ~/works          # フォルダの下のロックファイルを悪性の一覧と照合（sudo 不要）
sudo kanmonctl lock list              # kanmond が照合したロックファイルと結果
```
kanmond は `[lock] roots`（空なら `[persistence] roots`）の下を深さ 6 までたどり、ロックファイルが変わったときと、悪性の一覧が更新されたときに照合し直します。悪性の版が固定されていれば L1（critical）、git・別のホストの取得元は L2 で知らせます。`node_modules`・`.git`・仮想環境・`vendor` の下には入りません。対象は package-lock・pnpm-lock・yarn.lock・uv.lock・poetry.lock・requirements・Gemfile.lock・go.sum・Cargo.lock・composer.lock です。詳しくは [docs/lockfile.md](docs/lockfile.md)。

## ブラウザで履歴を見る
```bash
kanmonctl web            # ブラウザが開きます。Ctrl-C で終わります（sudo は不要）
kanmonctl web --no-open  # URL を表示するだけ
```
Mac ではメニューバーの「ブラウザ」でも開けます（30 分使わなければ自動で終わります）。画面は 3 つです。
- 履歴：警告の一覧と日ごとの件数。行を押すと、理由・プロセス・親・相手（AS・国・回線の種類）と元の JSON を出します
- プロセス：実行ファイルごとに、通信した相手を回数の多い順に出します
- つながり：親子のプロセスの木に、各プロセスの接続先・待受・受けた接続をぶら下げます。親の行には、その下で出た最も重い警告のレベルが付きます

このマシンの 127.0.0.1 だけで待ち受け、起動のたびに作るトークンが無いと開けません（Host ヘッダーも確かめます）。外部のサイトからは何も読みません。データは kanmond の状態ソケットから取るので、見られるのはソケットに許された利用者（root とログイン中の利用者）だけです。kanmon は通信したプロセスだけを記録するので、通信しなかったプロセスは祖先として名前だけ出ます。

## ログを共有する（記事・Issue 向け）
Mac ではメニューバーの「書き出す…」から、IP・ホスト名・ユーザー名・ホームのパス・コマンドの引数を伏せて書き出せます。期間・レベル・ドメインの伏せ方を選び、プレビューで確かめてから「表をコピー」（Markdown の集計表）か「保存…」（伏せたログ）を押します。伏せる処理は kanmond の中で行うので、アプリに生の値は渡りません。

コマンドでは次のとおりです（Linux も同じ）。
```bash
sudo kanmonctl export --summary                  # 集計の表（Markdown）。IP・ドメイン・パスは出ない
sudo kanmonctl export --hours 24 > shared.jsonl  # 伏せたログ。--domains mask でドメインも全部伏せる
```
同じ値には同じ記号（`IP-1`・`host-1`・`USER-1` 等）が付きます。ループバックと文書用の IP はそのまま残します。伏せるのは決まった形の値だけなので、プロジェクト名を含むファイル名などは残ります。共有する前に中身を見てください。

## ドキュメント
| 文書 | 内容 |
|---|---|
| [docs/detections.md](docs/detections.md) | 検知ルールの書き方、フィールド一覧、同梱ルール |
| [docs/configuration.md](docs/configuration.md) | 設定、CLI、許可/拒否ルール、保存先 |
| [docs/inspect.md](docs/inspect.md) | パッケージの更新の検査（`kanmonctl inspect`）の仕組み・特徴・点数、既知の悪性パッケージとの照合 |
| [docs/model.md](docs/model.md) | ローカル LLM のモデルの検査（hf-model-audit を呼ぶ）の使い方・仕組み |
| [docs/try.md](docs/try.md) | 試してから入れる（`kanmonctl try`）の使い方・仕組み・判定・限界 |
| [docs/lockfile.md](docs/lockfile.md) | ロックファイルの照合（`kanmonctl lock`・kanmond の見張り）の使い方・仕組み・対象 |
| [docs/guard.md](docs/guard.md) | kanmon guard（npm・pip・uv を入れる前に止める）の使い方・仕組み・対象外 |
| [docs/agents.md](docs/agents.md) | AI エージェントのハーネスの通信（`kanmonctl agents`・H1〜H3）、宛先の分類、設定でできること |
| [docs/mal-data.md](docs/mal-data.md) | 既知の悪性パッケージの一覧の作り方・配り方・署名の鍵 |
| [docs/design-v1.md](docs/design-v1.md) | 設計書（脅威モデル・アーキテクチャ・ロードマップ） |
| [CHANGELOG.md](CHANGELOG.md) | 変更履歴 |

## ロードマップ
- [x] **v0.1** 両 OS の監視・検知・通知、YAML ルール、replay、ビーコン、脅威インテル
- [x] macOS メニューバーアプリ（Kanmon.app）と状態ソケット
- [ ] Linux での遮断（eBPF + NFQUEUE、拒否マップのピン留め、フェイルオープン/クローズの切替）
- [ ] macOS での遮断（Network Extension、実行中プロセスの署名検証）
- [x] 宛先のドメイン名（DNS 応答・SNI の受け身の観測）と DNS の改ざん検知（hosts・DNS サーバー設定・DoH での照合）
- [x] 送信量の急増検知（V ルール）、宛先の AS と回線の種類
- [x] ブラウザの履歴ビューア（履歴・プロセスのつながり）
- [x] 既知の悪性パッケージ（OpenSSF）との手元での照合
- [x] kanmon guard：手元のレジストリの代理（npm・pip）で、悪性・公開直後の版を入れる前に止める
- [x] ローカル LLM のモデルの検査（新しい GGUF・テンプレートを hf-model-audit で調べ、通信と結び付ける）
- [x] ロックファイルの照合（package-lock・pnpm-lock・yarn.lock・uv.lock・poetry.lock・requirements。一覧の更新で照合し直す）
- [x] 試してから入れる（`kanmonctl try`：ネットワークを切ったコンテナで導入を試す。npm・pip・uv）
- [x] 悪性の一覧とロックファイルの照合を RubyGems・Go・crates.io・Packagist に広げる（v0.5.14）
- [x] uv も kanmon guard の対象にする（v0.5.15、試験的。`guard setup --uv`）
- [x] guard が通した版を記録し、悪性の一覧の更新で照合し直す（v0.5.16、G6）
- [x] pnpm・yarn 2 以降の tarball も guard を通す（v0.5.18。`guard setup --yarn`）
- [x] RubyGems・bundler の guard（v0.5.19。`guard setup --bundler`）
- [x] CI（GitHub Actions）の guard（v0.5.20。`action/guard`・`action/guard-report`）
- [x] AI エージェントのハーネスの通信を宛先の分類ごとに見る（v0.5.22。`kanmonctl agents`・H1〜H3）
- [x] CNAME での偽装を見る（v0.5.24。`destination.cname`・K1・`kanmonctl agents --apps`）
- [ ] AI エージェントのハーネスの設定の確認（テレメトリ・秘密のファイルの読み取り禁止・ホームでの起動）
- [ ] AI エージェントのスキル・MCP サーバー：一覧の作成、更新ごとの検査（agent-files-audit を呼ぶ）、MCP サーバーの通信と子プロセスの検知
- [ ] エディタの拡張機能（VS Code・Cursor・Open VSX）：入っている拡張と公開の削除・悪性の一覧の照合
- [ ] Web サーバー向けのルール（PHP・WordPress）：Web サーバーのプロセスからのシェルの起動・見慣れない宛先・公開フォルダへの新しい .php
- [ ] ブラウザの拡張機能：入っている拡張と、報告された悪性の ID の照合
- [ ] NuGet の一覧、crates.io・Go・Composer の guard、コンテナのイメージ
- [ ] 新規登録ドメイン（NRD）フィード、syslog / SIEM 連携

順番は、見つかっている悪性の数・入れただけでコードが動くか・使う人の多さで決めています。版の番号は予定で、変わることがあります。

## 既知の限界
- **ポーリング方式**なので、収集間隔（既定 500ms）より短い接続は取りこぼすことがあります
- ドメイン名は DNS 応答と SNI から付けるので、**名前が分からない接続**があります（QUIC、ECH で SNI が隠れた接続、kanmon の起動前に引かれた名前、DNS over HTTPS を自前で使うアプリ）
- root を取られた後は止められてしまいます。`heartbeat_url` で外側から死活を監視してください
- コンテナや別の network namespace の通信は対象外です
- kanmon guard は TLS を開かないので、取得先の設定を無視するツールや、別のレジストリを直接指定した取得は止められません（`[guard] enabled = true` なら、直接の接続は G1 で知らせます）
- 既知の悪性パッケージの一覧に載るのは、報告された後です。公開直後のものは、guard の待ち時間（既定 3 日）と `kanmonctl try` で補います

## Issue・PR について
- 誤検知の報告を特に歓迎します。`kanmonctl export` で IP や名前を伏せたログを添えてもらえると、直す手がかりになります
- 読めていないロックファイルの形式や、対応してほしいツール（設定の場所・形式）を教えてもらえるだけでも助かります。ロックファイルの読み取りは形式ごとの純関数なので、テスト用の見本を 1 つ足せば確かめられます
- 開発ルールは [CLAUDE.md](CLAUDE.md) にあります（テストの宛先は RFC 5737 の文書用 IP に限る、検知ルールを変えたら replay の見本を足す、など）。攻撃に使えるコードは受け付けません
- 脆弱性は公開 Issue ではなく、[SECURITY.md](SECURITY.md) の手順で報告してください

## ライセンス
[Apache License 2.0](LICENSE)
