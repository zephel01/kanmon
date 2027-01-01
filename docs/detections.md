# 検知ルールの書き方

kanmon の判定は、すべて `detections/*.yaml` の検知ルールで決まります。新しい手口への対応は、**ルールを 1 ファイル書く → 過去ログで確かめる → 配置する** の 3 手順で行い、再ビルドは要りません。

## 手順
```bash
# 1) 書く（例：examples/detections/60-supply-chain.yaml）
# 2) 文法と既存ルールとの組み合わせを確認
kanmonctl check --detections /etc/kanmon/detections --extra ./my-rule.yaml
# 3) 過去ログに当てて、何件当たるか・誤検知が出ないかを見る
sudo kanmonctl replay --events /var/log/kanmon/events.jsonl \
  --detections /etc/kanmon/detections --extra ./my-rule.yaml --only X2
# 4) 配置（デーモンが 5 秒以内に再読込）
sudo install -o root -m 0644 ./my-rule.yaml /etc/kanmon/detections/
```
- 配置したルールに誤りがあると、デーモンは前のルールのまま動き続け、通知でそのことを知らせます。
- root で動かしている間は、root 所有かつ group/other が書き込めないファイルしか読みません（`strict_owner`）。一般ユーザー権限のマルウェアが「自分の点を下げるルール」を置けないようにするためです。
- 切り替え済みのログ（`events.YYYY-MM-DD.jsonl.gz`・`events.jsonl.1` 等）も `--events` に渡せます。`.gz` は展開しながら読みます。`-` を渡すと標準入力から読みます。

macOS のパスは `/Library/Application Support/kanmon/etc/detections` と `/Library/Logs/kanmon/events.jsonl` です。

## 書式
```yaml
lists:
  my_hosts: [evil.example, bad.test]
detections:
  - id: X2                      # 一意（重複はエラー）
    name: short_name
    points: 30                  # 負の値で減点
    description: 通知に表示する短い説明（日本語）
    kinds: [connect]            # connect / accept / listen / raw_socket / beacon_report（省略時は全部）
    when:
      all:                      # all / any / not を入れ子にできる
        - { field: destination.registered_domain, op: in, value: "@my_hosts" }
        - not: { field: process.code_signature.status, op: eq, value: apple }
```
- `description` は通知と `kanmonctl alerts` にそのまま表示されます。
- 演算子は次の 15 種類です：`eq` `ne` `in` `not_in` `prefix` `suffix` `contains` `regex` `cidr` `gt` `gte` `lt` `lte` `exists` `missing`。`cidr` は IP アドレスが範囲に含まれるかを判定します（例：`value: ["149.154.160.0/20"]`）。
- `"@名前"` は `lists` の値に展開されます。`ci: true` を付けると大文字・小文字を区別しません。
- フィールドが配列の場合は、どれか 1 つが一致すれば真になります。
- `prefix` の値を `~/` で始めると、`/Users/*/`・`/home/*/`・`/root/` のいずれかに一致します。
- キー名を書き間違えるとエラーになります。

## 点数と動作
| 合計 | レベル | 動作 |
|---|---|---|
| 0–29 | info | 記録のみ |
| 30–59 | notice | 通知 |
| 60–99 | warn | 閉じるまで残る警告（macOS はダイアログ） |
| 100 以上 | critical | 同上（脅威インテルに一致した通信は常にこのレベル） |

導入直後の学習期間（既定 7 日）は、warn 以上だけを通知します。閾値は設定ファイルの `[thresholds]` で変えられます。

## 参照できるフィールド
| フィールド | 内容 |
|---|---|
| `network.kind` / `direction` / `transport` / `scope` | 種別（connect / accept / listen / raw_socket / beacon_report / dns_integrity / bytes_report / persistence / inspect / package / guard / model / lockfile）、方向、tcp / udp / raw / packet / dns、loopback / lan / internet / all |
| `process.executable` / `name` / `args` / `user` / `uid` | 実行ファイル、引数、ユーザー |
| `process.code_signature.status` | apple / app_store / developer_id / signed_other / invalid / resources_modified（検証に失敗したが、変わったのはアプリの中のコード以外のファイルだけ。v0.5.5）/ config_modified（同じくコード以外だが、設定のデータ plist・json・xml を含む。v0.5.15）/ adhoc / unsigned / package / unmanaged / unknown |
| `process.code_signature.changed_files` | 検証に失敗したとき、署名の後に変わったファイル（`path` は .app からの相対パス、`change` は added / modified / missing、`sha256`）。最大 50 件。macOS（v0.5.15） |
| `process.code_signature.changes_digest` | changed_files の組の指紋（SHA-256）（v0.5.15） |
| `process.code_signature.changes_new` | 変わったファイルの組が、同じ実行ファイルで前に見た組と違う（v0.5.15） |
| `process.code_signature.team_id` / `signing_id` / `package` | 署名者、パッケージ名 |
| `process.hash.sha256` / `proc_key` | ハッシュ、安定識別キー |
| `process.start` / `process.parent.start` | 開始時刻（RFC 3339）。pid の使い回しを見分ける（v0.5.7） |
| `kanmon.own_viewer` | kanmon 自身の履歴ビューア（`/usr/local/bin/kanmonctl` か `/usr/bin/kanmonctl` で、ファイルも置き場所も root だけが書ける）のループバックでの待受なら true。S2・S3 を付けない（v0.5.8） |
| `kanmon.own_guard` | kanmon guard 自身の上流への接続なら true：決まった場所（`/usr/local/sbin/kanmon-guard` か `/usr/sbin/kanmon-guard`、ファイルも置き場所も root だけが書ける）の guard を、guard の専用ユーザーで動かし、443 へつないだもの、または 127.0.0.1 の `[guard] port` で待ち受けたもの。S2・S3 を付けない（v0.5.10） |
| `process.ancestors` | 親から上へ最大 6 段の祖先（`pid`・`name`・`start`）。ブラウザの「つながり」で親子の木を組むのに使う（v0.5.7） |
| `process.parent.name` / `parent_chain` | 親プロセス、親から上へ最大 6 段の実行ファイル名。インタプリタはスクリプト名も入る（`node …/npm-cli.js` → `node`・`npm-cli.js`、`python -m pip` → `pip`） |
| `process.exe_deleted` / `memfd` / `hidden` / `interpreter` / `script` | 削除済み、メモリ上（memfd）、隠しファイル、インタプリタとスクリプト |
| `process.file_age_s` / `first_seen_age_s` | 実行ファイルの更新からの秒数、kanmon が初めて見てからの秒数 |
| `source.ip` / `port`、`destination.ip` / `port` / `domain` / `registered_domain` | 端点。`domain` は DNS 応答・TLS の SNI を受け身で読んで付ける（v0.2 以降。名前が分からない接続では空） |
| `destination.domain_source` | 名前の出どころ：`sni`（その接続の TLS ClientHello）/ `dns`（DNS 応答で引かれた名前）/ `sni_ip`（同じ IP への別の接続の SNI） |
| `dns.question.name` / `dns.resolved_ip` | DNS の問い合わせ名と答え（`dns_integrity` のみ） |
| `file.path` | 対象のファイル（hosts の書き換え） |
| `kanmon.dns.finding` | DNS の改ざん検知の種類：`hosts_changed` / `resolver_changed` / `crosscheck_mismatch` / `private_answer` / `private_answer_published`（DoH でも同じローカルの IP。持ち主が公開した記録で、同梱ルールは点を付けない）/ `conflicting_answer` / `conflicting_answer_same_as`（食い違った答えがどれも同じ AS。CDN の揺れで、同梱ルールは点を付けない）/ `unexpected_resolver` |
| `kanmon.dns.watched` / `redirected` / `unknown_public` / `unknown_public_isp` | 監視リストのドメインが関わる / hosts で他所へ向けられている / 見慣れない公開 DNS / その DNS がどれも住宅用回線（回線事業者）の AS にある |
| `kanmon.dns.added` / `removed` / `added_scope` / `server` / `other` / `tls` | 追加・削除された行や DNS サーバー、追加先の範囲、応答した DNS サーバー、比較相手の答え（N4 では DoH の答え）、答えの IP ごとの証明書の確認結果（N3） |
| `kanmon.dns.ttl` | 応答の TTL（秒、N4）。リバインディングは短い TTL で答えを切り替える |
| `kanmon.ti_match` / `ti_source` | 脅威インテルに一致したか、どのリストか |
| `kanmon.dest_first_for_process` / `port_first_for_process` / `listen_new` | ベースラインとの差分（学習期間中は常に false） |
| `kanmon.profile.stable` / `new_dest` / `known_dests` / `quiet_days` | いつもの形（宛先）：形が安定しているか、安定しているのに初めての登録ドメインか、知っている宛先の数、最後に新しい宛先が増えてからの日数 |
| `kanmon.profile.new_hour` / `hour` | いつもの形（時間帯）：観測 7 日以上のプロセスが、初めての時間帯（0〜23）に通信した |
| `kanmon.profile.new_child` / `parent` | いつもの形（親子）：子の種類が安定している親が、初めての子を起動し、その子が通信した |
| `kanmon.profile.new_asn` / `asn` | いつもの形（AS）：宛先の AS が安定しているプロセスが、初めての AS へ（v0.5.1） |
| `destination.as.number` / `destination.as.organization.name` | 宛先の AS 番号と名前（AS のデータがあるときだけ。名前はクラウド・CDN・住宅用の一覧にある AS だけ） |
| `destination.geo.country_iso_code` | 宛先の AS の登録国。**記録だけで、同梱ルールは点数に使わない**（踏み台を国内に置かれると当てにならない） |
| `kanmon.net_type` | 宛先の回線の種類：`cloud` / `cdn` / `residential` / `unknown`（`22-asn.yaml` の `cloud_asns`・`cdn_asns`・`residential_asns` で決まる。一覧に無ければ `unknown`） |
| `kanmon.names_active` | DNS・SNI の観測が動いていて、起動から 5 分たっている。偽のときは「名前が無い」を判断に使わない |
| `kanmon.profile.volume_ratio` / `volume_max` | いつもの形（送信量、`bytes_report`）：今回 ÷ これまでの最大、これまでの最大（バイト） |
| `kanmon.dga_score` | 自動生成ドメインらしさ（0〜1、ドメインがあるときだけ） |
| `destination.cname` | DNS 応答で見た CNAME の並び（宛先の名前から順に。平文の DNS を見られたときだけ。v0.5.24） |
| `kanmon.cname_target` / `kanmon.cname_offsite` / `kanmon.cname_tracker` | CNAME の実際の向き先 / 向き先の登録ドメインが宛先の名前と違う / 向き先が `43-cname.yaml` の `cname_trackers` に当たる（当たった行）（v0.5.24） |
| `kanmon.agent` | AI エージェントのハーネス（claude・codex・grok・gemini・opencode・ccr 等）。名前・実体のパス・スクリプトのパス（node 等で動くもの）から決める。名前は大文字小文字まで比べ、デスクトップアプリ本体（`Claude` 等）は対象外（v0.5.22） |
| `kanmon.agent_via` | `self`（ハーネス自身）/ `parent`（ハーネスが起動したプロセス。親の列にハーネスがいる）（v0.5.22） |
| `kanmon.agent_dest` | 宛先の分類：`storage` / `telemetry` / `model` / `auth` / `sync` / `update` / `other`。`42-agent.yaml` の lists で決める（宛先の名前があるときだけ。v0.5.22） |
| `kanmon.beacon.score` / `n` / `median_interval_s` / `mad_s` | ビーコン（`beacon_report` のみ） |
| `kanmon.bytes.out` / `window_s` | 1 つの宛先へ窓（既定 10 分）の間に送ったバイト数（`bytes_report` のみ） |
| `kanmon.persist.kind` / `change` / `detail` / `risky` | 居座りの種類（claude_hook / vscode_folderopen / pth_exec / workflow / git_hook / autostart / rc_pipe / pkg_registry（v0.5.10。`registry=…`・`index-url=…` の行だけを読む））、added / changed / removed、中身の要約、怪しい特徴（network / pipe_shell / inline_code / base64 / tmp_path。workflow は secrets_dump / secrets_send / oidc_token）（`persistence` のみ） |
| `package.name` / `version` / `type` | 調べたパッケージ（`inspect`）、kanmon guard が判定したパッケージ（`package`、v0.5.10）。type は pypi / npm。PyPI の名前は PEP 503 で正規化したもの |
| `kanmon.guard.decision` / `reason` / `id` / `detail` / `what` / `paused_until` | kanmon guard の判定（`package`・`guard`、v0.5.10）：block（止めた）/ filter（パッケージ情報から悪性の版だけを外した）/ allow（通した）/ pause（素通しが始まった）/ recheck（以前通した版が、悪性の一覧の更新で後から当たった。kanmond が出す、v0.5.16）。理由は malicious / cooldown / no_time / malformed / unverifiable / unreachable（レジストリに届かない。v0.5.21）/ hash_mismatch / all_removed / paused / ok。`id` は悪性一覧の OSV の id、`what` は tarball / file / meta、`paused_until` は素通しの期限（UNIX 秒）。[docs/guard.md](guard.md) |
| `kanmon.guard_active` | kanmond の `[guard] enabled = true`（npm・pip が guard を通る前提）。G1・G2 の前提（v0.5.10） |
| `kanmon.guard_rubygems` | guard_active で、かつ利用者の `~/.bundle/config` の rubygems.org の mirror か `~/.gemrc` の `:sources:` が guard（居座りの走査で読む）。G1r の前提（v0.5.19） |
| `kanmon.guard_uv` | guard_active で、かつ利用者の `uv.toml` に guard の proxy-index がある（居座りの走査で読む）。G1u の前提（v0.5.15） |
| `kanmon.model.verdict` / `checks` / `findings` / `source` / `repo` / `auditor_version` / `error` / `downloaded_by` | ローカル LLM のモデルの検査（`model`、v0.5.11）：判定（CRITICAL / WARN / OK / error / unscanned）、WARN 以上の hf-model-audit の check の ID、重い順の所見（上位 5 件の severity・check・title）、置き場（hf_cache / ollama / ollama_template / lmstudio / llamacpp / custom）、リポジトリ名・モデル名、hf-model-audit の版、検査できなかった理由、落としたとみられるプロセス（name・pid・parent_chain・domain）。[docs/model.md](model.md) |
| `kanmon.lock.format` / `packages` / `unpinned` / `malicious` / `hits` / `odd` / `odd_sources` / `odd_total` / `local_proxy` / `unreadable` / `error` / `reason` / `mal_generated` | ロックファイルの照合（`lockfile`、v0.5.12）：形式（npm / pnpm / yarn / uv / poetry / requirements）、読んだパッケージ数、版を固定していない行の数、悪性の一覧に当たったか（L1）と当たった版（生態系・名前・版・OSV の id・全版か）、通常のレジストリ以外の取得元があるか（L2）とその一覧（名前・版・kind（git / url / registry）・host、上限 20 件）と件数、手元の代理の URL が残っているか（L3）、読めなかったか（L4）と理由、照合し直した理由（changed / mal_updated）、照合に使った一覧の作成時刻。`file.path`・`file.size` にロックファイル。[docs/lockfile.md](lockfile.md) |
| `kanmon.model_alert_active` | 危険（CRITICAL・WARN）と判定したモデルがある間（判定から `[model] alert_days` 日）。M4・M5 の前提（v0.5.11） |
| `file.size` | モデルの大きさ（`model`、バイト） |
| `kanmon.inspect.features` / `count` / `base_version` | 差分から拾った特徴の一覧（[docs/inspect.md](inspect.md)）、所見の件数、比較した版（`inspect` のみ） |
| `kanmon.persist.module` | `.pth` が最初に読み込むモジュールのトップレベル名（`persistence` の pth_exec のみ） |
| `kanmon.persist_recent` | 直近（既定 24 時間）に、起動のたびに動く仕掛けが追加・変更された種類（pth_exec・claude_hook・vscode_folderopen・git_hook・rc_pipe・autostart）。通信のイベント（`connect`）に付く |
| `kanmon.bytes.open_paths` / `open_exts` / `open_size` / `out_per_open` | 報告の瞬間に開いていた通常ファイルのパス・拡張子・合計容量、送信量 ÷ 合計容量 |
| `kanmon.bytes.own_profile_only` | 開いているログイン情報のファイル（Cookies・Login Data）が、どれもアプリ自身のデータフォルダ（`Application Support/<アプリ名>/`）の下（Electron 等のアプリ。v0.5.5） |

## 同梱ルール
| ID | 内容 | 点 |
|---|---|---|
| S1 | 脅威インテル（既知の悪性 IP・ドメイン）に一致 | +100 |
| S2 / S2b | 未署名・ad-hoc・パッケージ管理外 / 署名の検証に失敗 | +20 / +40 |
| S2r | 署名の検証に失敗したが、変わったのはコード以外のファイル（言語ごとの文字列・画像等）だけ | +10 |
| S2c | S2r と同じくコードは変わっていないが、変わったファイルに設定のデータ（plist・json・xml）が含まれる | +20 |
| S2n | 署名の後に変わったファイルの組（パス・種類・SHA-256）が、同じ実行ファイルで前に見た組と違う | +15 |
| S3 | 実行ファイルが 24 時間以内に作成・更新された | +15 |
| S4 | 一時フォルダ・ダウンロード等から実行 | +25 |
| S5 | 削除済み・memfd・隠しファイル | +35 |
| S6 | 文書・メール・ブラウザの配下でシェル等が通信 | +40 |
| S7 / S7m / S7x | ビーコン（強・中）、信頼できない実行ファイルの周期通信。インターネットの宛先で間隔 1 秒以上のもの | +20 / +10 / +20 |
| S9 | 自動生成（DGA）らしいドメイン | +15 |
| S11 / S12 | 非標準ポートを初めて使う / 初めての宛先 | +10 / +10 |
| S14 | ブラウザ・OS の DNS（`system_resolvers`：mDNSResponder・systemd-resolved 等）以外が DNS を迂回（DoH / DoT） | +15 |
| S15 / S16 / S17 | 新しい待受を外部に公開 / インターネットから着信 / raw ソケット | +25 / +30 / +20 |
| S18 | トンネル・動的 DNS 系ドメイン | +10 |
| T-trusted | Apple 署名・公式パッケージ（curl・bash・ssh 等は除く） | −15 |
| A1 | いつもの形：いつも同じ宛先しか使わないプロセスが、初めての宛先へ（ブラウザは除く） | +20 |
| A2 | いつもの形：いつもと違う子（シェル・ダウンロード用のコマンド）が起動されて通信 | +25 |
| A2b | いつもの形：いつもと違う子が起動されて通信 | +10 |
| A3 | いつもの形：いつもの送信量の 10 倍以上（10MB 以上のとき。ブラウザは除く） | +25 |
| A4 | いつもの形：観測 7 日以上のプロセスが、使ったことのない時間帯に通信 | +10 |
| A5 | いつもの形：いつも同じ AS にしかつながないプロセスが、初めての AS へ（ブラウザは除く） | +10 |
| R1 | ブラウザ・P2P 以外が、住宅用回線の IP へ直接つないだ（`22-asn.yaml`。NTP は除く） | +25 |
| R2 | 名前の観測が動いているのに、ブラウザ・P2P 以外が名前を引かずにインターネットの IP へ直結（DNS・NTP・起動時の既存の接続、OS 付属のプロセス、宛先が CDN・クラウドの接続は除く） | +10 |

### 開発者を狙う手口（`40-developer.yaml`）
| ID | 内容 | 点 |
|---|---|---|
| D1 | 遠隔操作ソフト（AnyDesk・TeamViewer・RustDesk 等）が通信。サポート詐欺で悪用が多い | +40 |
| D2 / D2s | トンネルツール（ngrok・cloudflared・chisel 等）/ SSH のリバーストンネル（`-R`） | +25 / +30 |
| D3 / D3d | 開発・AI サーバー（LiteLLM・Ollama・Jupyter・DB 等）/ デバッガのポートを外部に公開 | +30 / +60 |
| D4 / D4p | パッケージ導入処理（npm・pip・cargo・makepkg 等）の配下から外部へ通信（宛先が公式の配布元と分かれば対象外）/ 非標準ポートへ通信 | +30 / +20 |
| D5 | スクリプト（node・python 等）がインターネットの非標準ポートへ通信 | +15 |
| D6 | AppleScript（osascript）またはその配下が通信（AMOS 等の情報窃取） | +40 |
| D7 | マイニングプールでよく使われるポートへ通信 | +30 |
| D8 | Telegram 以外のプロセスが Telegram のサーバーへ通信（盗んだ情報の送り先） | +40 |
| D9 | ブラウザ以外が、ペーストサイト・Webhook 受け口など盗んだ情報の置き場に使われやすいサービスへ通信 | +30 |
| D10 | パッケージ導入処理の配下から GitHub の書き込み口（API・Gist）へ通信 | +20 |
| D11 | AI コーディング CLI（claude・codex・grok 等。node で動くものは `kanmon.agent` で見る）が公式以外の宛先へ通信 | +30 |
| D9s | D9 に重ねる：送ったのがスクリプト（Python・node 等）かパッケージ導入処理の配下 | +30 |
| D12 / D12s | ブラウザ・ウォレット以外がブロックチェーンの公開 RPC（Ethereum・ICP 等。C2 の連絡先の置き場に使われる）へ通信 / それがスクリプトかパッケージ導入処理の配下 | +30 / +30 |

### AI エージェントのハーネス（`42-agent.yaml`、v0.5.22）
Claude Code・Codex・Grok Build・Gemini CLI・派生版（opencode・ccr 等）の通信を、宛先の分類（`kanmon.agent_dest`）で見る。見えるのは宛先の名前（DNS・SNI）と量だけで、通信の中身や URL の道筋は見えない。詳しくは [agents.md](agents.md)。

| ID | 内容 | 点 |
|---|---|---|
| H1 / H1p | ハーネス / ハーネスが起動したプロセスが、クラウドのストレージ（storage.googleapis.com・S3・Azure Blob・R2 等）へ送った（送信量の報告。ダウンロードは当たらない） | +60 / +30 |
| H2 | ハーネスがテレメトリの送り先（statsig・sentry・datadoghq 等）へつないだ（記録だけ。知らせない） | +5 |
| H3 | ハーネスが、モデル以外の宛先（テレメトリ・同期・分類にない宛先）へ 10 分で 5MB 以上を送った | +30 |

### CNAME での偽装（`43-cname.yaml`、v0.5.24）
自分の名前の下の名前を、第三者の追跡・不正検知・解析のサービスへ CNAME で向ける手口を見る。名前だけを見ると、その会社自身の通信に見える（例：Claude の `s-cdn.anthropic.com` → Sift の `b-0.hexagon-cdn.com`）。CDN へ向くのは普通なので、`cname_offsite` だけでは点を付けない。DoH で引くアプリや DNS を引かない接続では CNAME は取れない。

| ID | 内容 | 点 |
|---|---|---|
| K1 | 宛先の名前が、別の組織の追跡・不正検知・解析のサービスへ CNAME で向いている | +30 |

### DNS の改ざん検知（`25-dns.yaml`）
イベントの `network.kind` は `dns_integrity`。hosts と DNS サーバー設定は読むだけで、書き換えません。

| ID | 内容 | 点 |
|---|---|---|
| N1 / N1w / N1r | hosts が書き換えられた / 監視リストのドメインが含まれる / それが別のサーバーへ向けられている | +30 / +40 / +60 |
| N2 / N2p | DNS サーバーの設定が変わった（Wi-Fi の切り替えでも起きる）/ 見慣れない公開 DNS が設定された | +10 / +50 |
| N3 | 監視リストのドメインの答えが DoH で引き直した答えと食い違い、しかも答えの IP がそのドメインの正しい TLS 証明書を出さない | +70 |
| N4 / N4w | 公開ドメインがループバック・社内の IP に解決された / それが監視リストのドメイン。DoH でも同じ答えなら持ち主が公開した記録として `private_answer_published`（点なし）にする | +30 / +30 |
| N5 / N5w | 同じ問い合わせに中身の違う応答が届いた / それが監視リストのドメイン。食い違った答えがどれも同じ AS なら `conflicting_answer_same_as`（点なし） | +40 / +30 |
| N6 / N6u | 設定にない DNS サーバーから応答 / それがよく使われる公開 DNS でもない（記録のみ） | +10 / +10 |

### 送信量（`55-volume.yaml`）
イベントの `network.kind` は `bytes_report`。kanmond が「プロセス × 宛先」ごとに直近 10 分の送信量を集計し、1MB 以上のものを報告する（TCP のみ）。

| ID | 内容 | 点 |
|---|---|---|
| V1 | 10 分で 100MB 以上を 1 つの宛先へ | +20 |
| V2 | AI コーディング CLI（`kanmon.agent` を含む）が 50MB 以上 | +40 |
| V3 | パッケージ導入処理の配下から 1MB 以上 | +50 |
| V4 | 秘密情報・リポジトリの中身（`.env`・`~/.ssh`・`.git/objects` 等）を開いたまま 1MB 以上。Cookies・Login Data は、アプリが自分のものを開いているだけなら当てない | +50 |
| V5 | 開いているファイルの合計の 3 倍以上を送った（100MB 以上） | +15 |
| V6 | 名前の分からない宛先へ、署名の無いプロセスが 100MB 以上 | +15 |
| V9 | モデル・データ（GGUF・safetensors 等）を登録済みの置き場（Hugging Face 等）へ上げている | −40 |

正当な置き場は `upload_ok` に足す。開いているファイルは報告の瞬間のもので、送信前に閉じたファイルは見えない。

### 居座り（`60-persistence.yaml`）
イベントの `network.kind` は `persistence`。kanmond が 1 時間ごとに読むだけの走査をし、前回からの追加・変更を評価する（初回は基準の記録だけ）。

| ID | 内容 | 点 |
|---|---|---|
| P1 / P2 | Claude Code のフック / VS Code の folderOpen タスクが追加された | +40 / +40 |
| P3 | Python の `.pth` に import 行（起動のたびに実行）が追加された | +50 |
| P4 | GitHub Actions のワークフローが追加・変更された（記録のみ） | +10 |
| P5 / P6 | Git のフック / 自動起動（LaunchAgents・systemd 等）が追加・変更された | +30 / +30 |
| P7 | シェルの設定に、ダウンロードしてそのまま実行する行が追加された | +60 |
| PR / PRt | 中身にダウンロード・パイプでの実行・インラインのコード・base64 / 一時フォルダの参照がある | +40 / +20 |
| P3u | P3 に重ねる：よく見る種類（`pth_known`）ではないモジュールを読み込む `.pth` | +20 |
| PW1 / PW2 | ワークフローに `toJSON(secrets)` / シークレットを外へ送る形・クラウドの一時認証を直接取る形が入った | +50 / +20 |

`.pth` は、プロジェクトの仮想環境（`.venv` 等）、`pip install --user`、`~/.venv`、pyenv・uv・pipx・conda・poetry の環境、`system = true` のときはシステムの Python（Homebrew・python.org・ディストリの dist-packages）も見る。site-packages の更新時刻を 1 分ごとに確かめ、変わったら 1 時間を待たずに走査し直す（`[persistence] watch_s`）。

### 2 段階の結び付け（`65-chain.yaml`）
盗む処理は「勝手に動き出す → 外へ送る」を省けない。起動のたびに動く仕掛けが増えたあと（`kanmon.persist_recent`）、スクリプトの実行環境が初めての宛先へ送ったら重くする。

| ID | 内容 | 点 |
|---|---|---|
| C1 | `.pth` が増えたあと、Python が初めての宛先へ通信 | +30 |
| C2 | フック・folderOpen・Git のフック・rc・自動起動が増えたあと、スクリプトが初めての宛先へ通信 | +25 |

結び付ける期間は `[persistence] recent_window_s`（既定 24 時間）。Python 環境やプロジェクトの単位では結び付けず、種類の単位で見る（venv の python は実体の実行ファイルに解決されるため）。

監視リスト（`dns.watch_domains`）の既定値は、パッケージ配布元（npm・PyPI・crates.io 等）、GitHub、Hugging Face、AI ベンダーの API、主要なログイン画面です。

### kanmon guard（`75-guard.yaml`、v0.5.10）
`network.kind` が `package` のイベントは kanmon guard の判定、`guard` は一時的な素通しの始まり。G1・G2 は `kanmon.guard_active` のときだけ当たる。仕組みは [docs/guard.md](guard.md)。

| ID | 内容 | 点 |
|---|---|---|
| G1 | guard を使う設定なのに、npm・pnpm・yarn・pip（本体か配下）が `registry.npmjs.org`・`pypi.org`・`files.pythonhosted.org` へ直接つないだ（uv と guard 自身は除く） | +60 |
| G1t | guard を使う設定で、bun が `registry.npmjs.org` へ、yarn が `registry.yarnpkg.com` へ直接つないだ（tarball の直接の取得。bun・yarn 1 は tarball を guard に向け直さない。v0.5.18） | +30 |
| G1r | bundler・gem を guard に向けた（`kanmon.guard_rubygems`）のに、ruby（bundle・gem）が `rubygems.org` へ直接つないだ（v0.5.19） | +60 |
| G1u | uv を guard に向けた（`kanmon.guard_uv`）のに、uv の本体か配下が `pypi.org`・`files.pythonhosted.org` へ直接つないだ（v0.5.15） | +60 |
| G2 | `~/.npmrc`・pip.conf・`uv.toml` の proxy-index・`~/.yarnrc.yml` の `npmRegistryServer`（v0.5.18）の取得先が guard 以外に変わった、または guard の行が消えた | +30 |
| G3 / G3m | guard が止めた（レジストリに届かないものを除く） / 止めたのは既知の悪性パッケージ（合わせて critical） | +60 / +40 |
| G3n | guard がレジストリに届かずに止めた（名前が引けない・つながらない・時間切れ・上流の 5xx。悪性の判定ではない。v0.5.21） | +30 |
| G4 | 一時的な素通しが始まった | +30 |
| G5 | パッケージ情報から既知の悪性の版だけを外した（ほかの版は入れられる） | +30 |
| G6 | 以前 guard が通した版が、後から既知の悪性の一覧に載った（`kanmon.guard.decision = recheck`、v0.5.16） | +100 |

### ローカル LLM のモデルの検査（`80-model.yaml`、v0.5.11）
`network.kind` が `model` のイベントは、kanmond がモデルの置き場を見張り、持ち主のユーザーで hf-model-audit に調べさせた結果。仕組みは [docs/model.md](model.md)。

| ID | 内容 | 点 |
|---|---|---|
| M1 | モデルの検査が CRITICAL（末尾のペイロード・テンプレートの危険な指示・既知の悪性） | +100 |
| M2 | モデルの検査が WARN | +60 |
| M3 | 新しいモデルを検査できなかった（hf-model-audit が無い・失敗・読めない） | +10 |
| M4 | 危険なモデルがある間に、モデルの実行環境（Ollama・llama-server・LM Studio 等）の配下からシェル・ダウンロードのコマンドが外へつないだ | +40 |
| M5 | 危険なモデルがある間に、AI エージェントの配下からダウンロードのコマンドが外へつないだ | +30 |

### ロックファイルの照合（`85-lock.yaml`、v0.5.12）
`network.kind` が `lockfile` のイベントは、kanmond が作業フォルダのロックファイルを読み、固定された版を既知の悪性パッケージの一覧と照合した結果。ロックファイルが変わったとき（`reason = changed`）と、一覧が更新されて当たりが変わったとき（`reason = mal_updated`）に出る。仕組みは [docs/lockfile.md](lockfile.md)。

| ID | 内容 | 点 |
|---|---|---|
| L1 | ロックファイルに既知の悪性パッケージの版が固定されている | +100 |
| L2 | 通常のレジストリ以外の取得元（git・別のホストの tarball・別の索引） | +30 |
| L3 | 手元の代理（kanmon guard 等）の URL が残っている | +5 |
| L4 | ロックファイルを読めなかった（壊れている・大きすぎる） | +5 |

### パッケージの更新の検査（`70-inspect.yaml`）
イベントの `network.kind` は `inspect`。`kanmonctl inspect` が作り、特徴（I1〜I26）と組み合わせ（IC1〜IC6）で点数を付ける。一覧と点数は [docs/inspect.md](inspect.md)。

検知ルールを変えたら、`tests/fixtures/replay-cases.jsonl` に期待値を足してください。`cargo test` が回帰を検出します。
