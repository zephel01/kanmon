# Changelog

このプロジェクトの主な変更を記録します。書式は [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/)、バージョンは [Semantic Versioning](https://semver.org/lang/ja/) に従います（1.0 までは、大きな段階でマイナー、その段階の中での機能追加と修正でパッチを上げます）。

バージョンを上げた変更が main に入ると、GitHub Actions がタグ `v<版>` とリリースを作ります（本文はこのファイルの該当節）。

## [Unreleased]

## [0.5.24] - 2027-01-01
### 追加
- CNAME での偽装を見る（[docs/detections.md](docs/detections.md)）
  - DNS 応答の CNAME の並びを覚え、接続と送信量の報告のイベントに `destination.cname` を付ける。`kanmon.cname_target`（実際の向き先）・`kanmon.cname_offsite`（登録ドメインが違う）・`kanmon.cname_tracker`（追跡・不正検知のサービスの一覧に当たった行）も入れる
  - 新しい検知ルール K1（+30）：宛先の名前が、別の組織の追跡・不正検知・解析のサービスへ CNAME で向いている。一覧（`43-cname.yaml` の `cname_trackers`）は AdGuard の cname-trackers（MIT）の向き先と、Sift・LexisNexis ThreatMetrix。同梱ルールは 137 件
  - きっかけ：Claude の Web・Desktop が自社の `s-cdn.anthropic.com`（CNAME で Sift の `b-0.hexagon-cdn.com`）から不正検知の仕組みを読み込んでいた件。名前だけを見ると Anthropic 自身の通信に見える
- `kanmonctl agents --apps`：AI のデスクトップアプリ（Claude・ChatGPT・Codex・Cursor 等）の本体の通信も数える。宛先に CNAME の向き先を並べる
- 宛先の分類：`claude.ai`・`claude.com`・`github.com` はその名前だけをログインにした（`downloads.claude.ai` は更新、`api.github.com` は分類にない宛先）。テレメトリに `decibelinsight.net`（画面の操作の記録）と `conversionsapigateway.com`（Meta の広告の計測）を足した（Mac の実測）
### 直した
- docs/agents.md と 42-agent.yaml の Grok Build の件の説明から、確かめられない記述（`--no-telemetry` でも止まらなかった）を外した。確かめられるのは「Improve the model」をオフにしても止まらなかったことまで

## [0.5.23] - 2026-12-31
### 追加
- `kanmonctl logs`：ログを残す期間を見る・変える（[docs/configuration.md](docs/configuration.md)）
  - `sudo kanmonctl logs status`：設定（events.jsonl・動作ログの残す日数、切り替え方、SQLite の保存日数）と、実際に残っているファイル（いちばん古い日付・本数・合計）、1 日あたりの量と残す日数での見積もり
  - `sudo kanmonctl logs keep --events 30 [--log 30] [--db 120]`：設定ファイルの該当の値だけを書き換える（コメント・ほかの行は残す）。元を `kanmon.toml.bak-日時` に残し、kanmond を再起動する（`--no-restart` で再起動しない）。1〜3650 日。短くした分は次の切り替えで消える
  - `rotate = "size"`（v0.5.5 までの既定）の環境は、`--daily` を付けたときだけ日付ごとの切り替えにする

## [0.5.22] - 2026-12-31
### 追加
- AI エージェントのハーネス（Claude Code・Codex・Grok Build・Gemini CLI・派生版）の通信を見る（[docs/agents.md](docs/agents.md)）
  - イベントに `kanmon.agent`（どのハーネスか。node 等で動くものはスクリプトのパスで見分ける）・`kanmon.agent_via`（自身か、ハーネスが起動したプロセスか）・`kanmon.agent_dest`（宛先の分類：storage / telemetry / model / auth / sync / update / other）を追加
  - 新しい検知ルール（`42-agent.yaml`）：H1・H1p（クラウドのストレージへ送った、+60 / +30）、H2（テレメトリへつないだ、+5。記録だけ）、H3（モデル以外へ 10 分で 5MB 以上、+30）。同梱ルールは 136 件
  - 分類の lists は `=名前`（その名前だけ）・`*`（glob）・それ以外（その名前と下の名前）で書く。名前の分からない宛先は、提供元が公開しているアドレス範囲（`agent_model_cidrs`。Anthropic）でモデルに分ける
  - `kanmonctl agents`：ハーネスごとに宛先を分類別に並べ、接続の回数と送った量を出す。`--since`・`--until` でテレメトリをオフにした前後を比べられる。導入前のログも数える
### 変更
- D11（AI CLI が公式以外の宛先へ）と V2（AI CLI が 50MB 以上）が、node で動くハーネス（Gemini CLI 等）も `kanmon.agent` で見るようにした

## [0.5.21] - 2026-12-30
### 変更
- kanmon guard がレジストリに届かずに止めたもの（名前が引けない・つながらない・時間切れ・途中で切れた・上流の 5xx・429）を、理由 `unreachable` として分けた。これまでは `unverifiable` に入り、悪性や公開直後の版を止めたときと同じ G3（WARN 60 点）で知らせていた（[docs/guard.md](docs/guard.md)）
  - 止める動きは変えない（確かめられないものは止める）。TLS の失敗（証明書を確かめられない等）は `unverifiable` のまま
  - 新しいルール G3n（+30、notice）：レジストリに届かずに止めた。G3 はこれを含めない。同梱ルールは 132 件
  - 通知の題は「… を止めた（レジストリに届かない）」。本文に「悪性の判定ではありません。ネットワークが戻ってからやり直せば通ります」
  - ネットワークが切れている間に続けて止めたものは、パッケージが違っても通知を 1 件にまとめる（抑止の時間は `dedup_minutes`。履歴には 1 件ずつ残る）
  - CI の Action（guard-report）の理由の表示に「レジストリに届かない」を追加

## [0.5.20] - 2026-12-29
### 追加
- CI（GitHub Actions）で kanmon guard を使う Action（[docs/guard.md](docs/guard.md) の「CI」）
  - `zephel01/kanmon/action/guard`：ジョブの中で guard を 127.0.0.1 に立ち上げ、npm・pnpm・yarn 2 以降・pip・bundler・gem（uv は指定したときだけ）の取得先を guard に向ける。既知の悪性パッケージと、公開から 3 日（`cooldown-days`）より新しい版を入れる前に止める。kanmon-guard はリリースから取り、`gh attestation verify` で kanmon の release.yml が作ったものかを確かめてから使う。悪性の一覧は kanmon-data から取り、署名を確かめる
  - `zephel01/kanmon/action/guard-report`：止めたものをジョブの Summary の表と `::error` の注記に出し、guard を止める。止めたものがあればステップを失敗にする（`fail-on-block`）
  - 今は Linux（x86_64）のランナーだけ。ジョブの通信の監視は入れていない
- リリースに `kanmon-guard-<版>-x86_64-linux.tar.gz`（kanmon-guard 単体、成果物の証明つき）を追加
- kanmon-guard の `--decisions-log <file>`：判定を 1 行 1 件の JSON で追記する（Action が Summary に出すため）

## [0.5.19] - 2026-12-29
### 追加
- kanmon guard が RubyGems（bundler・gem）も扱う（`/rubygems/`）。bundler と gem はどちらも compact index で取得する（bundler 4.0・RubyGems 3.5 で確認）（[docs/guard.md](docs/guard.md)）
  - `/info/<名前>` から止める版（悪性・公開から日が浅い・公開日時が分からない）の行を外す。`/gems/<名前>-<版>.gem` は `/info` の公開日時で判定してから sha256 と照合して渡す。`/versions`（約 25 MB）は Range・ETag をそのまま中継する
  - `kanmonctl guard setup --bundler`：`~/.bundle/config` に rubygems.org の mirror、`~/.gemrc` の `:sources:` に guard を書く（印つき。`remove` で元に戻す）。Gemfile.lock には `remote: https://rubygems.org/` が残る。`status` に bundler・gem の行
  - G1r（+60）：bundler・gem を guard に向けたのに、ruby（bundle・gem）が rubygems.org へ直接つないだ。G2 は `~/.bundle/config`・`~/.gemrc` の取得先の変更も見る。イベントに `kanmon.guard_rubygems`。同梱ルールは 131 件
  - 悪性の一覧の RubyGems（約 4,400 件）が、入れる前に止める対象になる
  - `/info` には、返した中身の MD5 を ETag として付ける（bundler 1.x は ETag を中身の MD5 と照らす。macOS 標準の bundler 1.17.2 で確認）
### 修正
- kanmond が guard の判定を受け取るとき、止めた判定は受け手が詰まっていても捨てないようにした（ほかの知らせは従来どおり、詰まっていたら捨てる）

## [0.5.18] - 2026-12-29
### 追加
- pnpm と yarn 2 以降も、tarball まで kanmon guard を通るようにした（これまではパッケージ情報だけが guard を通り、tarball は registry.npmjs.org から直接取っていた）。guard は要求の User-Agent（`pnpm/…`、yarn 2 以降は `got (…)`）を見て、そのツールにだけ tarball の URL を guard の `/npm/` に向け直す。取得先から組み立てた URL と同じ形なので、pnpm-lock.yaml・yarn.lock に URL は残らない。ロックファイルで固定された版も、tarball を渡す前に判定とハッシュの照合をする（pnpm 10.28・12.31、yarn 4.12・4.19 で確認）
- `kanmonctl guard setup --yarn`：`~/.yarnrc.yml` に `npmRegistryServer` と、`unsafeHttpWhitelist` の 127.0.0.1 を書く。足した行に印を付け、`remove` はその行だけを外して前の値に戻す。`status` に yarn 2 以降の行、プロジェクトの `.yarnrc.yml` と `YARN_NPM_REGISTRY_SERVER` の上書きの注意
- G1t（+30）：bun と yarn 1 が tarball をレジストリから直接取った（bun・yarn 1 は guard が URL を向け直すとロックファイルに 127.0.0.1 が残るため、向け直していない。パッケージ情報は guard を通るので止める版は入らないが、tarball の照合と記録は効かない）
- G2 は `~/.yarnrc.yml` の `npmRegistryServer` の変更も見る（居座りの走査で読む）。同梱ルールは 130 件

## [0.5.17] - 2026-12-29
### 修正
- kanmon guard の下で `npx` と `npm pack` が 404 で失敗していた（v0.5.10 から）。npm 10 の pacote は tarball の URL を組み直すときに、設定した取得先のパス（`/npm/`）を落としてルートに取りに来る（`/<名前>/-/<ファイル>.tgz`）。guard はルートに来た npm の tarball の形のものだけを `/npm/` と同じ処理に回すようにした（名前の確かめ・判定・ハッシュの照合はそのまま。止める側に倒れていたので、悪性を通すことはなかった）。`npm install` は別の組み立て方なので影響は無かった

## [0.5.16] - 2026-12-29
### 追加
- kanmon guard が通した版を記録しておき、悪性の一覧が更新されるたびに照合し直す。後から悪性の一覧に載った版を G6（+100、critical）で知らせる（[docs/guard.md](docs/guard.md)）
  - `npx`・`uvx`・グローバルな導入のように、ロックファイルが残らない取得も拾う（ロックファイルの照合ではこれまで拾えなかった）
  - 記録するのは guard が実際にファイルを渡したもの（素通し中を含む）。エコシステム・名前・版ごとに、最初と最後に通した時刻、回数、頼んだプロセス（例：`npm ← node ← claude`）を持つ。通知の本文にも出す
  - 記録は `data_dir/guard-seen.json`。最後に通してから `[guard] seen_days`（既定 180）日たったものと、5 万件を超えた古いものは消す。一覧は照合するときだけ読み込み、常には持たない
  - 同じ当たりは毎日は知らせない。1 回の照合で 1 件ずつ知らせるのは 50 件までで、残りはまとめて 1 件
  - `kanmonctl guard status` に「通した版の記録」と「後から悪性の一覧に載った版」の件数を出す（kanmond の状態に `guard_seen` を追加）
  - `kanmon.guard.decision` に `recheck` を追加。同梱ルールは 129 件

### 修正
- macOS のメニューバーアプリ（Kanmon.app）が終わってしまうと、次のログインまでアイコンが消えたままになっていた（終わった原因は特定できていない）
  - LaunchAgent を `KeepAlive` にし、理由にかかわらず 30 秒あけて起動し直すようにした
  - メニューの「終了」は、launchd の登録を外してから閉じる（次のログインまで起動しない。今までと同じ）
  - ウィンドウを開いていないアプリが macOS の自動終了の対象にならないよう、自動終了と突然終了も止めた（`Info.plist` と起動時の両方）
  - 反映には `macos/build-app.sh && macos/install-app.sh` で入れ直す
- README の kanmon guard の説明に、v0.5.15 で加えた uv（試験的）を反映した

## [0.5.15] - 2026-12-28
### 追加
- uv も kanmon guard の対象にできる（試験的。`kanmonctl guard setup --uv`。[docs/guard.md](docs/guard.md)）
  - uv の proxy-index（プレビュー機能）で、`uv.lock` には元の URL（pypi.org・files.pythonhosted.org）を残したまま、取得だけを guard に向ける
  - guard に `/uv/simple/`（索引。止める版を消し、ファイルの URL を artifact-base-url の下に向け直す）と `/uv/packages/`（配布ファイル。上流の同じパスを索引と突き合わせて判定し、sha256 と照合してから返す）を追加。uv.lock があると uv は索引を見ずに取りに来るので、ロック済みの悪性の版もここで止まる
  - setup は手元の uv が proxy-index を読めるかを確かめてから `uv.toml` に書く（uv 0.14 で確認。0.13.0 以前は読めない）。remove は書き足した部分だけを戻す。status に uv の行
  - G1u（+60）：uv を guard に向けたのに、uv が PyPI へ直接つないだ。G2 に `uv.toml` の guard の proxy-index の変化を追加（居座りの走査の範囲を広げたので、基準は差分を出さずに取り直す）

### 変更
- macOS の署名の検証に失敗したとき
  - 失敗の理由を、実行ファイルのパスに加えて `.app` のパスでも取り、どちらかでコード以外だけの変更と分かればそちらを採る（実機で、ヘルプの画像が後から足された入力メソッドが「改ざんの疑い」になった）
  - codesign の終了コードと出力を kanmond.log に残す（同じ実行ファイルは 1 回、全体で 20 件まで）
  - 署名の後に変わったファイル（パス・種類・SHA-256、最大 50 件）をイベントに残し、通知にも 3 件まで出す
  - 設定のデータ（plist・json・xml）が変わったものは `config_modified`（S2c、+20）として、画像・文字列だけ（S2r、+10）より重く見る
  - 変わったファイルの組が、同じ実行ファイルで前に見た組と違えば S2n（+15）で知らせ直す
  - 検証に失敗したものは、実行ファイルが同じでも 10 分ごとに調べ直す（バンドルの中だけが変わる場合に気づくため）
  - ad-hoc 署名は、データだけの変更でも ad-hoc のまま扱う（軽い状態に替えて点を逃がさない）
  - codesign の理由の行（file added: 等）を stdout からも読む。launchd から動かす kanmond では stderr に出ず、コード以外だけの変更でも「改ざんの疑い」になっていた（入力メソッドの件の原因）
- CI は main への push と PR だけで走らせる（同じコミットの二重の実行をやめる。手動の起動もできる）
- CI を組み直し、Mac を取りに行く回数を減らす（GitHub の macOS arm64 のランナーが混んでいて、ジョブがランナーに受け取られないまま約 15 分で取り消されていた）
  - macOS のジョブを 1 つにまとめ（Rust のテスト → Kanmon.app のビルド）、Linux のジョブが通ってから動かす
  - 文書（.md・docs/）だけの変更では macOS のジョブを `if` で飛ばす（`paths-ignore` は必須のチェックが残るので使わない）
  - macOS 専用のコードの clippy を Linux でも走らせる（`--target aarch64-apple-darwin`、C は何もしないコンパイラで通す）
  - 同じ PR への新しい push で、古い実行を取り消す（concurrency）
  - ランナーが付かずに取り消されたとき（注記の "not acquired by Runner" で確かめる）、失敗したジョブを `rerun-failed-jobs` でまとめて再実行する（`ci-retry.yml`、3 回目まで）。本物の失敗があるときはしない
  - 手動起動で macOS の種類を選べる（急ぐときだけ `macos-15-intel`。Intel で通っても arm64 の確認にはならない）

### ドキュメント
- `tools/mal-data/mal-data.yml`（kanmon-data の CI の控え）を、6 エコシステムの一覧の配布と、配る前の件数の確かめ（エコシステムごとの下限）に合わせた
- README（日英）を v0.5.14 に合わせて更新：版のバッジ・注記・.deb/.rpm の例、仕組みの図に `kanmonctl try` とコンテナ・一覧のエコシステム・ロックファイルの形式、同梱ルールの数（125 件）、`mal check` の新しい書き方、guard の uv の予定、既知の限界（guard が止められないもの、一覧に載るまでの間）、ロードマップ（ツールのプラグインの順番）、Issue・PR についての案内
- 設計書のロードマップに v0.5.14 と「9. ツールのプラグイン」を追記
- `.github/scripts/__pycache__`・`tools/mal-data/__pycache__` を誤って含めていたので消し、`.gitignore` に `__pycache__/` を足した

## [0.5.14] - 2026-12-28
### 追加
- 既知の悪性パッケージの一覧を、npm・PyPI に加えて RubyGems・Go・crates.io・Packagist にも広げた（[docs/mal-data.md](docs/mal-data.md)）
  - 既定の取得先を `mal2.kmal.gz` に変更。取れないときは npm・PyPI だけの `mal.kmal.gz` を取る。設定ファイルに古い既定の URL が書いてあれば読み替える
  - 一覧に知らないエコシステムの行があっても、一覧全体を拒まずにその行だけ飛ばす
  - `kanmonctl mal check` が `gem:`・`go:`・`cargo:`・`composer:` を受ける
- ロックファイルの照合が `Gemfile.lock`・`gems.locked`・`go.sum`・`Cargo.lock`・`composer.lock` を読む（[docs/lockfile.md](docs/lockfile.md)）。`vendor` フォルダの下は見ない

### 変更
- `tools/mal-data/build_mal.py` に `--ecosystems`（既定 `npm,pypi`、`all` で全部）を追加。`tools/mal-data/mal-data.yml` は `mal.kmal.gz` と `mal2.kmal.gz` の両方を作る

## [0.5.13] - 2026-12-27
### 追加
- 試してから入れる：`kanmonctl try`（[docs/try.md](docs/try.md)）
  - `npm install <名前>…`・`npm ci`・`pip install …`・`uv sync` を、ネットワークを切ったコンテナ（OrbStack・Docker・Podman。`--network none`・読み取り専用・`--cap-drop ALL`・自分の uid）の中で一度試す。取得は手元で、スクリプトを動かさずに行う（npm は `--ignore-scripts`、pip・uv は wheel だけ）
  - コンテナの中で `strace -ff` を取り、外への接続・おとり（偽の認証情報）や認証情報の置き場の読み込み・curl 等の起動・シェルの設定への書き込みを危険、導入時のスクリプト（パッケージ名とコマンド）を要確認とする。終了コード 0・2・3・1、`--json`
  - `--then-install`：OK・要確認なら、確認してから同じロックファイルで手元に入れる（危険なら入れない）
  - 試すためのイメージは、digest で固定した元のイメージから初回に手元で作る（`packaging/try/Dockerfile`）。コンテナの実行環境が無いときは止める（閉じ込めずには動かさない）
- `kanmonctl guard setup` が、`~/.npmrc` で導入時のスクリプトを止めていなければ、`npm config set ignore-scripts true` を勧める案内を出す（設定は変えない）
- ハーネスにケース AB（手元だけの偽の npm レジストリで、postinstall がおとりを読み・外へつなぎ・.bashrc に書くと危険、スクリプトの無いものは OK）

## [0.5.12] - 2026-12-27
### 追加
- ロックファイルの照合（[docs/lockfile.md](docs/lockfile.md)）
  - package-lock・npm-shrinkwrap・pnpm-lock・yarn.lock（v1・Berry）・uv.lock・poetry.lock・requirements*.txt から固定された版と取得元を読み、既知の悪性パッケージの一覧（v0.5.9）と照合する。読むだけで、npm・uv 等は呼ばず、ネットワークにも出ない
  - kanmond が `[lock] roots`（空なら `[persistence] roots`）の下を見張り、ロックファイルが変わったときと、悪性の一覧が更新されたときに照合し直す。一覧の更新では、当たりが変わったものだけを知らせる（入れた後で悪性と分かった版に気づける）
  - イベント `network.kind = lockfile`（`kanmon.lock.*`）。状態は `lock-state.json`
- 検知ルール `85-lock.yaml`：L1（悪性の版が固定されている、critical）、L2（git・別のホストの取得元）、L3（kanmon guard 等の手元の代理の URL が残っている）、L4（読めなかった）
- `kanmonctl lock check <file|dir>…`（sudo 不要、終了コード 0・3・2・1）・`kanmonctl lock list`
- ハーネスにケース AA（テストの鍵で署名した一覧で、L1・L2・L3、node_modules を見ないこと、一覧の更新で照合し直すこと、lock check の終了コード）

### 修正
- kanmon guard の判定で、すぐ終わる npm 等を頼んだプロセスとして引けないことがあった。kanmond の走査に時間がかかる機械（CPU の少ない環境等）では、プロセスを探す前に接続が消えていた。guard は新しい接続の最初の要求で kanmond に知らせ、kanmond が送信元ポートから頼んだプロセスと親を探して取っておくのを待ってから応答する（最大 300 ms。kanmond が無い・返事が無いときは待たない）。プロセスが終わっていても、取っておいた情報から名前と親の並びを付ける。走査の最中に届いた知らせを、プロセスを探さずに捨てていたのも直した。引けなかったときは理由を kanmond.log に残す（起動から 20 回まで）

## [0.5.11] - 2026-12-27
### 追加
- ローカル LLM のモデルの検査（[docs/model.md](docs/model.md)）
  - kanmond が Hugging Face のキャッシュ・Ollama・LM Studio・llama.cpp・Jan・GPT4All と `[model] roots` を見張る。見るのは名前・大きさ・時刻だけで、中身は読まない
  - 新しい GGUF の書き込みが落ち着いたら、ファイルの持ち主のユーザーで [hf-model-audit](https://github.com/zephel01/hf-model-audit) を呼ぶ（root では動かさない。環境変数を消し、シェルを通さない）。Ollama はマニフェストからモデル本体の blob を取り、テンプレートは `host --no-walk` の `host.ollama_*` を使う
  - 結果を `model-state.json` に残し、同じものは調べ直さない（hf-model-audit の版が上がったとき・7 日ごとに調べ直す）
  - イベント `network.kind = model`（`kanmon.model.*`・`file.size`）。直前にモデルの配布元へつないだプロセスを「落としたとみられるプロセス」として付ける
- 検知ルール `80-model.yaml`：M1（CRITICAL）、M2（WARN）、M3（検査できなかった）、M4（危険なモデルがある間に、モデルの実行環境の配下からシェル・ダウンロードのコマンドが外へ）、M5（同じ間に、AI エージェントの配下からダウンロードのコマンドが外へ）。`kanmon.model_alert_active`
- `kanmonctl model check <path|owner/name>`（hf-model-audit を自分のユーザーで呼ぶ）・`kanmonctl model list`（検査した後に消したファイルは「（削除済み）」と付けて残す）
- 状態ソケットの `guard_enabled`
- ハーネスにケース Z（標準ライブラリだけで作るテスト用の GGUF。末尾は PE のシグネチャだけの無害なバイト列で、悪性のコードは使わない。root だけが読めるファイルが読めないことで、検査を root で動かしていないことも確かめる）

### 変更
- `kanmonctl guard setup` は、kanmond がすでに `[guard] enabled = true` なら、有効にする案内を出さない。`guard remove` は、有効なときだけ false に戻す案内を出す

## [0.5.10] - 2026-12-27
### 追加
- kanmon guard：npm・pip を入れる前に止める、手元のレジストリの代理（新しい実行ファイル `kanmon-guard`、[docs/guard.md](docs/guard.md)）
  - 127.0.0.1:18873 だけで待ち受け、権限なしの専用ユーザー（macOS `_kanmonguard`、Linux `kanmon-guard`）で常駐する。TLS は開かず、独自の証明書・システム拡張も使わない。上流へは検証付きの https
  - 既知の悪性パッケージ（v0.5.9 の一覧）と、公開から 3 日未満の版（クールダウン、`--cooldown-days`）を止める。公開日時が分からない・一覧が無いか 7 日より古い・上流に届かない・ハッシュが合わないときも止める
  - npm：パッケージ情報から止める版を消し、`latest` を残った版に付け替える。tarball の URL は書き換えないので、ロックファイルの取得先は `registry.npmjs.org` のまま。tarball は版を判定し直し、integrity と照合してから返す（ロックファイルで固定した版も止める）。外した版と理由は `npm view <名前> _kanmonGuard` で見られる
  - pip：PEP 691（JSON）と PEP 503（HTML）の索引から止めるファイルを消し、ファイルの URL を guard に向け直す。ファイルは索引と sha256 が一致するものだけを、判定し直してから返す
  - 一時的な素通し `sudo kanmonctl guard pause 15m`（root だけ、最長 60 分）。素通し中もハッシュと悪性の一覧は見る
- kanmond：guard の判定を受けるソケット（guard のユーザーと root からだけ）。送信元ポートから、頼んだプロセスと親子（Claude Code・Codex の配下の npm 等）を引いてイベント（`network.kind = package`・`guard`）にする
- 検知ルール `75-guard.yaml`：G1（guard を使う設定なのに npm・pip がレジストリへ直接つないだ）、G2（`~/.npmrc`・pip.conf の取得先が guard 以外に変わった）、G3・G3m（止めた・止めたのは悪性）、G4（素通しが始まった）、G5（パッケージ情報から悪性の版だけを外した）。G1・G2 は `[guard] enabled = true` のときだけ
- 居座りの走査に `pkg_registry`（`~/.npmrc` の `registry=`・pip.conf の `index-url` の行だけを読む。トークン等は読まない）。走査の範囲が広がったので、初回は基準を取り直す
- `kanmonctl guard setup`（`--dry-run`・`--npm-only`・`--pip-only`）・`remove`・`status`・`pause`・`resume`
- イベントのフィールド `kanmon.guard.*`・`kanmon.guard_active`。`package.*` を guard の判定にも使う
- 導入スクリプト・deb・rpm に kanmon-guard（launchd の `com.kanmon.guard`・systemd の `kanmon-guard.service`、専用ユーザーの作成）
- ハーネスにケース Y（guard を nobody で動かし、テスト用の悪性一覧で止まること・G1・G4 を確かめる。悪性のコードは使わない）

### 変更
- レジストリからの取得処理（https のみ・許可ホスト・TLS 検証）を新しいクレート kanmon-net に移し、inspect と guard で共有した。環境変数の代理（`HTTPS_PROXY`）を使うようにした
- README（日英）の仕組みの図とロードマップに guard を足した。ロードマップにローカル LLM のモデルの検査を足した

### 修正
- kanmon guard 自身のレジストリへの接続と待ち受けが、導入した日に NOTICE（S2・S3、未署名・24 時間以内のファイル）になっていた。決まった場所の guard を専用ユーザーで動かし、443 へつないだもの・127.0.0.1 で待ち受けたものは `kanmon.own_guard` として S2・S3 の対象から外す（v0.5.8 の `own_viewer` と同じ考え方）
- macOS の導入スクリプトが、bash 3.2 で「`$変数`」の直後の全角文字を変数名と読んで止まっていた。専用ユーザーを作る処理は、途中で止まってもやり直せる形にした
- Linux の systemd で動かしたとき、悪性パッケージの一覧の置き場所（`/var/cache/kanmon/mal`）に書けなかった（`ProtectSystem=strict` のため）。ユニットに `CacheDirectory=kanmon` を足した

## [0.5.9] - 2026-12-27
### 追加
- 既知の悪性パッケージの一覧との照合（OpenSSF Malicious Packages、npm・PyPI）
  - kanmond が kanmon-data の Release「mal-data」から毎日取り、**minisign の署名**・SHA-256・形式を確かめてから置く。作成時刻が手元より古い一覧（巻き戻し）は使わない。失敗したら前回分を使い続ける
  - `kanmonctl inspect` は最初に一覧を見て、本体の版が載っていれば取得もダウンロードもせずに critical（新しいルール I26）。新しく増えた依存も、全版が悪性として載っていれば I26
  - `kanmonctl mal check npm:名前@版 pypi:名前==版` で照合だけ（ネットワークに出ない。終了コード 0・3・1）。`kanmonctl mal status` で件数と作成日時
  - 設定 `[mal]`（enabled・url・refresh_hours・dir・file・pubkey）。置き場所は誰でも読める場所（macOS `/Library/Application Support/kanmon/mal`、Linux `/var/cache/kanmon/mal`）
  - 一覧の作り方（`tools/mal-data/build_mal.py`・`mal-data.yml`）と鍵の準備は docs/mal-data.md。署名は minisign 2 の SLH-DSA（耐量子）で、Ed25519 も受ける

### 変更
- docs/inspect.md の「限界」から、評価の節と食い違う一文（実物での答え合わせはまだ）を消した
- README（日英）の「仕組み」の図に、悪性パッケージの一覧と kanmonctl（inspect・mal・web）の流れを足した。ロードマップを今の状態に合わせた。inspect の例の検知ルールの場所を実際の場所（macOS・Linux）に直した
- docs/configuration.md の CLI の表に `kanmonctl mal`・`kanmonctl web` を足した。設計書のロードマップに「入れる前の防御」を足した

## [0.5.8] - 2026-11-28
### 変更
- ブラウザの履歴ビューアを開くたびに、kanmon 自身（kanmonctl の待受）が NOTICE 35 点（S2・S3）になっていたのを止めた。
  決まった場所（`/usr/local/bin/kanmonctl`・`/usr/bin/kanmonctl`）にあり、ファイルも置き場所も root だけが書ける kanmonctl の、
  ループバックでの待受だけを `kanmon.own_viewer` として S2・S3 の対象から外す。外への通信や、別の場所の kanmonctl はこれまでどおり
- 待受・raw ソケットの通知の見出しに矢印を付けない（「Stream Deck ◎ 待受 [::]:8888」。外へつないだように読めたため）。IPv6 の待受アドレスは [ ] で囲む
- ブラウザの詳細画面で、中身の無い行（相手のいない待受の「相手」など）を出さない
- ハーネス：shellcheck の警告を直した

## [0.5.7] - 2026-11-28
### 追加
- `kanmonctl web`：脅威の履歴とプロセスのつながりをブラウザで見る（読み取り専用）。Kanmon.app のメニューに「ブラウザ」を足した
  - 履歴：期間・レベル・ルール・文字列で絞り込める警告の一覧と、日ごとの件数。行から詳細（理由・プロセス・親・相手・元の JSON）へ
  - プロセス：実行ファイルごとに、通信した相手（回数・AS・国・回線の種類・最も重いレベル）と警告
  - つながり：親子のプロセスの木に、接続先・待受・受けた接続をぶら下げる。pid ＋ 開始時刻で 1 つのプロセスとみなす
  - 127.0.0.1 だけで待ち受け、起動のたびのトークン・Host ヘッダーを確かめる。画面は実行ファイルに埋め込み、CSP で外への通信とインラインのスクリプトを止める
- 状態ソケットに `history`・`event`・`process`・`tree` を追加（件数と期間に上限あり。アプリの接続中には数えない）
- イベントのフィールド `process.start`・`process.parent.start`・`process.ancestors`

### 変更
- Kanmon.app のメニューの「ログを表示」を「ログ」に縮めた（「ブラウザ」を置くため）

## [0.5.6] - 2026-11-27
### 変更
- ログ（`events.jsonl`）の既定を、サイズごと 5 本（50MB × 5、Mac の実機で約 3.5 日分）から、日付ごと 14 日分に変えた（`[jsonl] rotate = "daily"`・`keep_days = 14`）
- 新しい設定 `[jsonl] compress`・`[log] compress`（既定 true）：日付が変わったら前の日のファイルを裏で gzip にする（`events.YYYY-MM-DD.jsonl.gz`・`kanmond.YYYY-MM-DD.log.gz`）。`.gz.tmp` に書き終えてから名前を変え、その後で元を消すので、途中で止まっても中身は失われない。起動時に圧縮されずに残った分も圧縮する。テストの JSONL では元の 8% 前後になった
- `kanmonctl alerts` は、期間に入る日付ごとのファイル（`.gz` を含む）とサイズごとの `.N` を読む。`kanmonctl replay --events` は `.gz` をそのまま読む
- `[jsonl] rotate` に daily・size 以外を書くと起動時にエラーにする
- 住宅用回線の AS（`residential_asns`）を 19 件から 56 件に広げた（国内のコミュファ・QTnet・楽天モバイル等、海外の家庭向けが主の回線事業者）。中継網と混ざる大手の幹線 AS は入れていない。R1・R2・A5 と、N2p の除外（`unknown_public_isp`）に効く。AS の一覧どうしが重ならないことをテストで確かめる

### 注意
- 既にある設定ファイルは書き換えない。v0.5.5 までに入れた環境は `rotate = "size"` が書かれたままなので、日付ごとにするには設定を変える（README の「更新」を参照）。size から切り替えた後に残る `events.jsonl.1` … は消さないので、不要になったら手で消す

## [0.5.5] - 2026-11-25
Mac の実機の 1 週間分のログの精査（notice 以上 305 件）で見つかった誤検知を直した。

### 修正
- S16（インターネットから着信）：外へつなぐ接続を「着信」と誤判定していた。手元のポートの番号が、別のプロセスがループバックだけで待ち受けているポートと同じだと着信と見なしていた。待受の IP も一致するときだけ着信にする
- N5（同じ問い合わせに違う応答）：食い違った答えがどれも同じ AS なら、CDN の答えの揺れとして `conflicting_answer_same_as`（点なし）にする
- N2p（見慣れない DNS サーバー）：その DNS がどれも住宅用回線（回線事業者）の AS なら付けない（WARP・VPN を切ったときに DHCP で入る）。`kanmon.dns.unknown_public_isp`
- N4：公開サフィックスに無い名前（`.warp-svc` 等）は対象外
- V4：Cookies・Login Data は、Electron 等のアプリが自分のデータフォルダのものを開いているだけなら当てない（`kanmon.bytes.own_profile_only`）。他のアプリの Cookies を開いて送る形は当てる。一覧は `sensitive_paths` と `profile_secret_paths` に分けた
- A1（いつもの形の宛先）：名前の一番左が UUID なら外して覚える（`<UUID>.frame.claudeusercontent.com` が毎回別の宛先になっていた）
- R1：NTP（123 番）を除く。R2：OS 付属のプロセスと、宛先が CDN・クラウドの接続を除く
- S14：OS の DNS（`system_resolvers`：mDNSResponder・systemd-resolved 等）を除く
- 署名：検証に失敗しても、変わったのがアプリの中のコード以外のファイル（言語ごとの文字列・画像等）だけなら `resources_modified` とし、S2b（40 点）ではなく新しい S2r（10 点）にする

## [0.5.4] - 2026-11-19
### 修正
- N4（公開ドメインがローカルの IP に解決）：DoH でも引き直し、同じローカルの IP が返るなら、ドメインの持ち主が公開している記録（使われなくなった広告のドメイン等）として `private_answer_published` にし、点を付けない。DoH の答えが違う・引き直せないときは今までどおり N4。実機で pixel.advertising.com（192.168.18.7）と farm.plista.com（127.0.0.1）が、公開の DNS でも同じ答えを返していた
- N4 の通知に、DoH の答えと TTL を出す（`kanmon.dns.ttl`）
- 書き出しの集計で、プロセスの無いイベントを「?」ではなく「（DNS の観測）」「（居座りの走査）」と出す
- CI：パッケージの導入確認で、配布サーバーへの接続が一時的に切れても取り直す（apt・dnf の retries と timeout）

## [0.5.3] - 2026-11-19
### 追加
- **共有用の書き出し**：IP（宛先・送信元・DNS の答え・文字列の中）・ホスト名・ユーザー名・ホームのパス・メール・URL のクエリ・コマンドの引数（数だけ残す）・uid を伏せる。同じ値には同じ記号（`IP-1` 等）。ループバックと文書用の IP は残す。ドメインは「登録ドメインだけ残す」（既定）・「全部伏せる」・「そのまま」から選ぶ
  - Kanmon.app：メニューの「書き出す…」。期間・レベル・形式（集計の表／伏せたログ）・ドメイン・時刻の丸め・パスをファイル名だけに、を選び、プレビューを見てから「表をコピー」か「保存…」
  - 状態ソケットに `{"cmd":"export"}`。伏せる処理は kanmond（root）の中で行い、外へは伏せた後のデータだけを出す（上限 2 万件・8MB）
  - `kanmonctl export`：DB か JSONL から読む。`--summary`（Markdown の集計表）、`--domains`・`--paths-basename`・`--round-time`、`--map`（対応表を手元に保存。共有しない）

## [0.5.2] - 2026-11-19
### 追加
- 通知・メニューの警告・`kanmonctl alerts` の本文に、宛先の AS を 1 行出す（例：`宛先の回線: AS4713 OCN（住宅用回線・JP）`）
- `[jsonl] min_level`：events.jsonl に書く最低のレベル（既定 `info` は今までどおり全部）。`notice` にすると記録だけの接続を書かない。SQLite には全部残る。ただし `kanmonctl replay` は JSONL を読むので、新しいルールを試せるのは書いたイベントだけになる

### 修正
- 起動直後のメニューの件数が 0 件になる：最初の走査（macOS では署名の確認で時間がかかる）が終わるまで件数を出していなかった。起動時に SQLite から集計する
- `install-macos.sh`・`install-linux.sh`：`target/release` の実行ファイルの版がリポジトリの版と違えば止める（ビルドし忘れて古いものが入り、取り残されるのを防ぐ）。自動ではビルドしない
### 文書
- README（日英）の「仕組み」の図を最新にした（宛先の名前・送信量・居座りの走査・DNS の改ざん・AS のデータ・いつもの形・状態ソケットを追加）

## [0.5.1] - 2026-11-19
### 追加
- **宛先の AS と回線の種類**（設計書 §9.1b、`detections/22-asn.yaml`）
  - 宛先に `destination.as.number`・`destination.as.organization.name`・`destination.geo.country_iso_code`・`kanmon.net_type`（cloud / cdn / residential / unknown）を付ける。国は記録だけで、点数には使わない
  - R1：ブラウザ・P2P 以外が住宅用回線の IP へ直接（+25）。R2：名前の観測が動いているのに、名前を引かずにインターネットの IP へ直結（+10）
  - A5：いつも同じ AS にしかつながないプロセスが、初めての AS へ（+10、`kanmon.profile.new_asn`）
  - 一覧：`cloud_asns`・`cdn_asns`・`residential_asns`・`p2p_apps`（網羅はしていない。一覧に無い AS は unknown で点は付かない）
  - `kanmon.names_active`：DNS・SNI の観測が動いていて起動から 5 分たっているか
- **AS のデータの配布**：iptoasn.com（PDDL）のデータを kanmon-data リポジトリの CI が週 1 回だけ取り、縮めた形式（KASN1、約 3MB）で Release に置く。kanmond は 7 日ごと（端末ごとにずらす）に `.sha256` を見て、変わっていれば取る。SHA-256・形式・件数を確かめ、合わなければ前回分を使う。`[asn]`（`enabled`・`url`・`refresh_days`・`file`）
- `tools/asn-data/`：変換スクリプト（`build_asn.py`）と kanmon-data 用のワークフローの控え

## [0.5.0] - 2026-11-19
### 追加
- **プロセスごとの「いつもの形」との違い**（設計書 §9.5b、`detections/45-profile.yaml`、`kanmon.profile.*`）
  - 宛先（登録ドメイン）・動く時間帯・親 → 子・送信量を、プロセスごとに覚える
  - 形が安定しているプロセス（観測 3 日以上、知っている宛先 30 以下、最後に新しい宛先が増えてから 2 日以上）で違いが出たときだけ点数を付ける。毎日新しい宛先へ行くブラウザ等は対象にならない
  - A1 初めての宛先（20）、A2 いつもと違う子（シェル・ダウンロード用のコマンド、25）、A2b いつもと違う子（10）、A3 いつもの送信量の 10 倍以上（25）、A4 使ったことのない時間帯（10）
  - 設定：`[profile]`（`enabled`・`min_age_days`・`quiet_days`・`max_dests`・`max_children`・`hour_min_age_days`・`volume_min_mb`）
  - 学習期間中は記録するだけ。宛先の国・ネットワークは見ない（地理情報のデータを持たないため）

## [0.4.1] - 2026-11-19
Mac の実機のログ（約 1 日分）を精査して見つかった誤検知を直す。v0.2.5 以降で出た通知 36 件は、すべてこの 4 つだった。

### 修正
- V4（秘密情報を開いたまま 1MB 以上を送信）：ブラウザが自分の Cookies を開いたまま送るのを除く（Chrome で 1 日 20 件以上）。ブラウザ以外が Cookies を開いて送る場合は引き続き当たる
- V4：`sensitive_paths` の `.bundle` が macOS のプラグインのフォルダ（`〜.bundle/`）にも部分一致していた。Git の bundle は「パスが `.bundle` で終わる」で見る
- D11（AI の CLI が公式以外へ通信）：デスクトップアプリ（`〜.app/Contents/` の下。Claude.app 等）を除き、CLI だけを見る。`claudeusercontent.com`（公開サフィックスの一覧に載っているので末尾で比べる）を公式に入れる
- DGA らしさ（S9）：UUID の形の名前を評価しない。ハイフン区切りの数字だけの部分（Cloud Run のプロジェクト番号等）を外して評価する

## [0.4.0] - 2026-11-19
### 追加
- **Linux のパッケージ（.deb・.rpm）**をリリースに添付する。
  - `.deb`：ubuntu-22.04 でビルド（Debian 12・Ubuntu 22.04 以降）。`.rpm`：almalinux:9 でビルド（Fedora・RHEL 9 系）。libpcap のライブラリの名前が Debian 系（`libpcap.so.0.8`）と Fedora・RHEL 系（`libpcap.so.1`）で違うため、別々に作る
  - `/usr/sbin/kanmond`・`/usr/bin/kanmonctl`・`/etc/kanmon`（設定とルール。書き換えは更新で上書きしない）・systemd のユニット。自動では起動しない（`sudo systemctl enable --now kanmond`）
  - CI で、作ったパッケージを Ubuntu 22.04・24.04・Debian 12・Fedora・AlmaLinux 9 のコンテナに実際に入れて確かめる
- リリース：版に `-` が付くもの（`0.5.0-beta.1` 等）はプレリリースにする
- Issue テンプレート「動作報告」

### 変更
- 居座りの通知の見出しで、自動起動の例を OS に合わせる（macOS は LaunchAgents・LaunchDaemons、Linux は systemd・autostart）

## [0.3.1] - 2026-11-19
`kanmonctl inspect` を実物の悪性パッケージで評価して見方を足した。Webhook での通知。

### 追加
- **inspect の新しい特徴**（I21〜I25・IC5・IC6）：コードの中から取って置いて動かす形（Python の別名の import を含む）、復号して書いて動かす形、`__init__.py`・`setup.py`・`.pth` での読み込み・導入時の実行、GitHub のコミット・URL から取る依存、出来たばかり（30 日以内）かレジストリに無い依存、`binding.gyp` のコマンド展開、大量の空白で隠したコード、隠した PowerShell（UTF-16 の base64 も復号）
- `kanmonctl inspect --check-deps`（`--file` でも依存を調べる）、`--as-of`（その時点で調べたことにする）
- **Webhook**（`[[notify.webhooks]]`）：汎用 JSON・Slack・Discord。https のみ（ループバックだけ http 可）。本文の外から来た文字列で一斉通知・リンクの偽装をさせない。ホスト名は既定で入れない
- 評価の結果を `docs/inspect.md` に記録（DataDog の悪性パッケージのデータセット、良性 100 件）

### 修正
- inspect の誤検知：ブラウザ向けの配布物（`_next/static` 等）を見ていた、`||sh…` をシェルへのパイプとしていた、`huggingface/tokenizers` を認証ファイルとしていた、JS の `.get(`・`.exec(` だけで取得・起動としていた

### 文書
- 設計書に §10.4「遮断で守る約束」を追加（TLS を開けない・応答を溜めない・ループバックと LAN は既定で止めない・例外は全検査から外す・理由と「今回だけ許可」を出す・新しいルールはまず記録だけ）。第2弾の引き継ぎ（HANDOFF.md）に確認項目を追加

## [0.3.0] - 2026-11-18
パッケージの更新の検査（`kanmonctl inspect`）。

### 追加
- **`kanmonctl inspect`**：PyPI・npm のパッケージの「指定した版」と「1 つ前の版」の差分を取り、増えた部分だけから、盗む処理によく出る形を拾って点数を付ける（`detections/70-inspect.yaml`、I1〜I20・IC1〜IC4）。詳しくは `docs/inspect.md`
  - 特徴：`.pth`、導入時のスクリプト、新しいトップレベル、入口の変更、難読化、環境変数の収集、認証ファイルのパス、親からの切り離し、外への送り先、ブロックチェーンの RPC、IP 直書きの URL、base64 に隠した URL、ダウンロード実行、CI のシークレット、アーカイブの不正・上限超え、公開の付帯情報（公開から日が浅い・前の版からすぐ・公開者の違い・証明の消失）
  - コードは実行も import もしない。アーカイブはメモリ上で読み、ディスクに展開しない。不正なパス・リンクは中身を読まず所見にする。大きさ・件数・圧縮比に上限
  - 取得は https のみ（pypi.org・files.pythonhosted.org・registry.npmjs.org）。リダイレクトも同じ範囲。ハッシュを照合する。OS の証明書（社内の TLS 検査等）も信頼する
  - `--file` / `--base-file` で手元のファイルを調べる（ネットワークを使わない）。`--json`。終了コード 0 / 2（warn）/ 3（critical）/ 1（エラー）
  - 良性のパッケージ 20 件の最新の更新で、すべて notice 未満を確認（`docs/inspect.md`）

### 修正
- README.en.md に v0.2.6 の変更（ルール数・`.pth` の確かめ方）が入っていなかった


## [0.2.6] - 2026-11-18
2026-11-17 の agent-framework（PyPI、`.pth` で Python の起動のたびに認証情報を送る）と、ブロックチェーンを連絡先の置き場にする手口（keyv・ChainDrop・CanisterWorm）への対応。

### 追加
- **仕込みと送信の結び付け**（`detections/65-chain.yaml`、C1・C2）：起動のたびに動く仕掛け（`.pth`・フック・folderOpen・Git のフック・rc・自動起動）が増えたあと 24 時間以内に、スクリプトの実行環境が初めての宛先へ送ったら重くする。通信のイベントに `kanmon.persist_recent` を付ける（`[persistence] recent_window_s`）
- **ブロックチェーンの公開 RPC**（D12・D12s、`chain_rpc`・`chain_rpc_suffixes`・`chain_apps`）：ブラウザ・ウォレット以外が Ethereum・ICP の公開 RPC へ繋いだら加点。スクリプトやパッケージ導入処理の配下ならさらに加点
- **D9s**：盗んだ情報の置き場（webhook.site 等）への通信が、スクリプトかパッケージ導入処理の配下なら +30（D9 と合わせて警告）
- **P3u**：よく見る種類（`pth_known`）ではないモジュールを読み込む `.pth` が増えたら +20（P3 と合わせて警告）。イベントに `kanmon.persist.module`
- **PW1・PW2**：ワークフローに `toJSON(secrets)`（+50）/ シークレットを外へ送る形・`ACTIONS_ID_TOKEN_REQUEST_*` の直接利用（+20）が入ったら加点（2026-11 の盗んだ GitHub 認証によるワークフロー注入）
- `.pth` を見る場所を追加：`~/.venv`、pyenv・uv（tools・python）・pipx・conda／miniforge・poetry の環境、`system = true` のときはシステムの Python（Homebrew・python.org の Framework・ディストリの dist-packages）
- site-packages の更新時刻を 1 分ごとに確かめ、変わったら 1 時間を待たずに走査し直す（最短 2 分おき、`[persistence] watch_s`）
- `kanmonctl scan --kind <種類>`：種類で絞る。`--kind pth_exec` はシステムの Python も見て、読み込むモジュール名を添える

### 変更
- 走査の範囲を広げたので、更新後の最初の走査は差分を出さずに基準を取り直す（新しく見る場所のものがまとめて「追加」と出ないように）


## [0.2.5] - 2026-11-18
居座り（開発ツールの設定・自動起動への仕込み）の検知。

### 追加
- **居座りの検知**（`detections/60-persistence.yaml`、P1〜P7・PR・PRt）：kanmond が 1 時間ごとに読むだけの走査をし、前回からの追加・変更をイベント（`persistence`）にする。初回は基準の記録だけ
  - Claude Code のフック（`.claude/settings.json`）、VS Code の folderOpen タスク（`.vscode/tasks.json`、コメント付き JSON に対応）、Python の `.pth` の import 行、`.github/workflows`、Git のフック、LaunchAgents・LaunchDaemons・systemd、シェルの rc のダウンロード実行
  - 中身にダウンロード・パイプでの実行・インラインのコード・base64・一時フォルダの参照があると重くなる。自動起動は「起動するコマンド」（plist の ProgramArguments・systemd の ExecStart）だけを見る。ワークフローは CI の設定として URL 等が普通に書かれるので、特徴は付けず変化だけを知らせる。シェルの rc は `curl … | sh`・`$(curl …)`・`base64 -d | sh` の形だけを拾う
  - 走査の場所は `[persistence] roots`（既定 `~/kanmon-work`）。kanmond は root で動くので、`~/` はログイン中のユーザーのホームに読み替える。`node_modules`・`target` 等は潜らない
- **`kanmonctl scan`**：同じ走査をその場で行い、一覧を表示する（`--risky` で怪しいものだけ、`--json`）。`sudo` 不要

## [0.2.4] - 2026-11-18
macOS の導入スクリプトで kanmond が起動しないことがある問題の修正。

### 修正
- `packaging/install-macos.sh`・`macos/install-app.sh`：`launchctl bootout` の直後の `bootstrap` が「Bootstrap failed: 5: Input/output error」で失敗し、kanmond が登録されないまま終わることがあった（v0.2.3 の更新で発生）。止まりきるのを待ってから入れ替え・登録し、失敗したらやり直す。すでに登録済みなら `kickstart -k` で再起動する。最後にプロセスが起動したかを確かめ、起動していなければ対処の案内つきでエラーにする（`packaging/launchd-lib.sh`）
- 疑似環境（`KANMON_PREFIX`）での導入では launchd に触らない
- CI：導入スクリプトの shellcheck と、launchd の入れ替えの確認（`tests/harness/launchd_lib_test.sh`。launchctl を差し替えて、競合・登録拒否・通常の 3 通り）

## [0.2.3] - 2026-11-18
送信量の検知、S7（周期通信）の誤検知の削減、ログの日付ごとの切り替え。

### 追加
- **送信量の検知**（`detections/55-volume.yaml`、V1〜V6・V9）：「プロセス × 宛先」ごとに直近 10 分の送信量を集計し、1MB 以上を `bytes_report` として報告する。量だけでなく、開いているファイル（名前・拡張子・容量）、宛先、親プロセスと組み合わせて判定する
  - AI コーディング CLI がリポジトリ（`.git/objects`）や `.env` を開いたまま大量に送る、パッケージ導入処理の配下から 1MB 以上を送る、などを加点
  - GGUF・safetensors 等を Hugging Face 等の登録済みの置き場へ上げる正当な送信は減点
  - Linux は netlink の sock_diag（`tcpi_bytes_acked`）、macOS は `nettop` で接続ごとの送信量を読む。TCP のみ（QUIC 等の UDP は対象外）。LAN の宛先は数えない
- **ログの日付ごとの切り替え**：kanmond の動作ログを kanmond 自身が書き、日付が変わったら `kanmond.YYYY-MM-DD.log` に切り替えて 14 日残す（`[log]`）。`events.jsonl` も `[jsonl] rotate = "daily"` で日付ごとにできる（既定はサイズごとのまま）
- 設定 `[volume]`・`[log]`・`[jsonl] rotate` / `keep_days`

### 変更
- **S7 / S7m**：+30 / +15 → +20 / +10。署名のあるアプリの定期的な問い合わせ（更新確認・API のポーリング）だけでは記録のみにした。信頼できない実行ファイル（S7x）と組み合わさると通知になる。LAN の宛先（AirDrop 等）と、間隔が 1 秒未満のもの（連続した通信）は対象外。`beacon_report` に宛先の範囲（`network.scope`）を付けた
- macOS の launchd の標準エラーの出し先を `kanmond.stderr.log` にした（起動直後の失敗だけが入る）

## [0.2.2] - 2026-11-18
v0.2.1 の Kanmon.app が Command Line Tools だけの環境でビルドできなかった問題の修正。

### 修正
- **Kanmon.app のビルドの失敗**：警告の一覧ウィンドウが SwiftUI の `@State`（マクロ）を使っており、Command Line Tools だけの環境ではマクロのプラグインが無いためビルドできなかった。状態を `ObservableObject` で持つように書き換えた。CI に、マクロを使っていないかの検査を追加
- v0.2.0 が記録した N3（DoH と食い違っただけで、証明書は確かめていない）が、再起動後に v0.2.1 の見出し「正しい証明書を出さない」で表示されていた。証明書の確認結果が無いものは「暗号化 DNS の答えと合わない」と出す

### 変更
- kanmond のログ（kanmond.log）の各行に時刻を付けた

## [0.2.1] - 2026-11-18
メニューバーの件数から警告の一覧を開けるようにし、v0.2.0 の DNS 検知の誤検知を減らした。

### 追加
- **警告の一覧ウィンドウ（Kanmon.app）**：メニューの件数（critical・warn・notice）を押すと、そのレベルの 24 時間分の警告を一覧で開く。ルール別の件数で絞り込み、文字列で検索でき、行を押すと詳細を出す。メニュー下部の「一覧」からも開ける
- 状態ソケットの要求 `{"cmd":"alerts","level":"notice","hours":24,"limit":500}`：期間内の警告とルール別の件数を返す（DB を読み取り専用で開く）。警告に当たったルールの ID（`rules`）を付けた
- `docs/configuration.md` に、更新・起動・停止の手順を追加

### 変更
- **N3**：暗号化 DNS（DoH）の答えと食い違うだけでは知らせない。答えの IP に TLS で接続し、そのドメインの正しい証明書が出ないときだけ知らせる（+70、warn）。CDN が問い合わせ元によって違う IP を返すことによる誤検知（github.com・apple.com・google.com 等）をなくした。OS に入っている証明書（社内の TLS 検査用など）も信頼する
- **N6・N6u**：+20 / +20 → +10 / +10（記録のみ）。IPv6 の RA で配られる ISP の DNS 等でも起きるため。偽応答の割り込みは N5 で見る。一度でも設定に出た DNS サーバーは覚えておき、「設定にない」としない

### 修正
- D9（持ち出し先のサービス）と S14（DNS の迂回）が、Chrome の補助プロセス（「Google Chrome Helper (Renderer)」等）をブラウザと見なさず鳴っていた。ブラウザ名の前方一致（`browser_prefixes`）でも除外する

## [0.2.0] - 2026-11-18
宛先のドメイン名と DNS の改ざん検知、macOS メニューバーアプリ。

### 追加
- **宛先のドメイン名**：DNS 応答と TLS ClientHello の SNI を受け身で読み（libpcap、プロミスキャスなし、DNS の設定は変えない）、接続イベントに `destination.domain`・`registered_domain`・`domain_source` を付ける。ドメインでの脅威インテル照合、DGA・トンネル系ドメインのルール（S9・S18）が実際の通信で効くようになった
- **DNS の改ざん検知**（`detections/25-dns.yaml`、N1〜N6）：hosts の書き換え（監視リストのドメインを別サーバーへ向ける行は critical）、DNS サーバー設定の変更（見慣れない公開 DNS は warn）、Cloudflare の DoH での引き直しと照合、公開ドメインのローカル IP への解決、応答の食い違い、設定にない DNS サーバーからの応答
- **開発者向けルール**：D9（ペーストサイト・Webhook 受け口など持ち出しに使われやすいサービス）、D10（パッケージ導入処理の配下から GitHub の書き込み口へ）、D11（AI コーディング CLI が公式以外の宛先へ。追加ルール例 X1 を同梱化）
- 設定 `[dns]`（`enabled`・`interfaces`・`hosts_path`・`resolv_conf`・`check_interval_s`・`crosscheck`・`doh_url`・`crosscheck_interval_min`・`watch_domains`・`private_ok_suffixes`）
- kanmond のビルド機能 `capture`（既定で有効。libpcap が必要。無効にすると名前付けなしでビルドできる）
- **macOS メニューバーアプリ（Kanmon.app）**：アイコンの色で状態を表示（緑・黄・赤・灰）、直近の警告一覧、警告の詳細ウィンドウ（コピー可）、学習期間の残り日数、既読管理。SwiftUI（macOS 13 以降）。`macos/build-app.sh` / `macos/install-app.sh`
- **状態ソケット（読み取り専用）**：kanmond が状態と直近 50 件の警告を Unix ソケットで返す。接続相手の uid を検証する（root・ログイン中のユーザー・許可した uid のみ）
- 設定：`status_socket`、`status_allowed_uids`、`notify.defer_to_app`（アプリが動いている間はローカル通知をアプリに任せる）
- CI：macOS で Kanmon.app のビルドと署名検証
- **開発者を狙う手口の検知ルール**（`detections/40-developer.yaml`、11 件）：遠隔操作ソフト、トンネルツールと SSH のリバーストンネル、開発・AI サーバーとデバッガのポートの外部公開、パッケージ導入処理の配下からの通信、スクリプトによる非標準ポートへの通信、osascript の通信、マイニングプール向けのポート、Telegram 以外のプロセスから Telegram のサーバーへの通信
- 検知ルールの演算子 `cidr`（IP アドレスの範囲判定）
- 親プロセスの列にスクリプト名を追加（`npm-cli.js`・`pip`・`makepkg` 等）。インタプリタ経由のパッケージマネージャも判定できるようにした

### 変更
- D4（パッケージ導入処理の配下からの通信）は、宛先が公式の配布元（npmjs.org・pypi.org・crates.io 等）と分かったときは対象外にした
- Linux でのビルドに libpcap の開発用ファイル（Ubuntu は `libpcap-dev`）が必要になった
- Apple 署名・公式パッケージの減点（T-trusted）を ssh・scp・sftp・rsync には適用しない
- 追加ルールの例を「AI コーディング CLI が公式以外の宛先へ通信（X1）」に差し替え。パッケージ導入時の通信は D4 として正式ルールに入れた

### 修正
- Kanmon.app が kanmond の応答を解釈できず「停止中の可能性」と表示していた問題（`counts_24h` のキー名の変換が一致していなかった）。キーを明示し、Rust と Swift の両方で同じ JSON フィクスチャを検証するテストを追加
- kanmond を再起動するとメニューバーの「直近の警告」が空になっていた問題。起動時に直近 24 時間の警告を DB から読み戻す
- ログイン項目で Kanmon.app と kanmond が汎用アイコン（exec）で表示されていた問題。アプリのアイコンを追加し、launchd のジョブをアプリに関連付けた（`AssociatedBundleIdentifiers`）

### 修正（誤検知・重複）
- macOS の Cryptex 内にある Apple 純正バイナリ（例：com.apple.WebKit.Networking）が「署名の検証に失敗」と誤判定されていた。OS が封印・検証している領域（`/System/`・`/usr/bin/` 等）は検証の対象外とし、`--strict` だけが失敗する場合も改ざんとはみなさない
- kanmond の再起動をまたいで、同じビーコン警告が繰り返し出ていた。抑制の記録を DB でも確認する
- Kanmon.app が、kanmond の再起動で読み戻された古い警告をダイアログで出していた。アプリの起動時刻、または最後に出した警告より新しいものだけを出す

## [0.1.0] - 2026-11-18
第1弾：監視と通知のみ（遮断なし）。

### 追加
- **kanmond**：macOS / Linux の監視デーモン
  - 収集：Linux は `/proc/net` と `/proc/<pid>/fd`、macOS は `lsof` と libproc。どちらもポーリング方式（既定 500ms）
  - プロセス識別：macOS は codesign（Team ID・署名 ID・`--verify --strict` で改ざん検出）、Linux は dpkg / rpm の所有パッケージ。両 OS で SHA-256、親プロセスの列、インタプリタはスクリプト単位で識別
  - 学習モード（既定 7 日）と、ベースラインとの差分（初めての宛先・ポート・待受）
  - 脅威インテル：Feodo Tracker・Spamhaus DROP（https のみ、日次で更新）とローカルの拒否リスト
  - ビーコン周期性のスコア（RITA の考え方を簡略化）、DGA らしさのスコア
  - 通知：warn 以上は閉じるまで残る表示（macOS はダイアログ、Linux は期限なし通知）、理由の説明付き。ntfy への送信、死活監視の heartbeat
  - 保存：JSONL（ECS 互換の項目名、ローテーション付き）と SQLite（WAL）
- **検知ルール（YAML）**：19 件を同梱。14 種類の演算子、共有リスト、ホットリロード、root 所有チェック
- **許可/拒否ルール（rules.json）**：署名・パッケージ・ハッシュ・パスで指定。具体的なルールを優先し、有効期限も付けられる
- **kanmonctl**：`alerts` / `tail` / `status` / `beacon` / `check` / `replay`
- 導入スクリプト（systemd / launchd）。旧名 netmon からの自動移行に対応
- テスト：単体テスト、検知ルールの回帰テスト、Linux ハーネス（RFC 5737 宛のみ）、CI（Linux / macOS）

### 変更
- 旧仮称 netmon から kanmon に改名。netmon 時代のログは kanmonctl が自動で読み替える

### 修正
- macOS の CI で、Linux 専用コードの `dead_code` 警告がエラーになっていた問題（#1）

[Unreleased]: https://github.com/zephel01/kanmon/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zephel01/kanmon/releases/tag/v0.1.0
