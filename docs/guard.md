# kanmon guard：npm・pip を入れる前に止める（v0.5.10）

kanmon guard は、手元で動くレジストリの代理です。npm・pip の取得先を guard に向けておくと、次のものを**入れる前に**止めます。

- 既知の悪性パッケージ（OpenSSF Malicious Packages に載っている版。一覧は kanmond が毎日取り、署名を確かめて置いたもの）
- 公開から日が浅い版（既定 3 日。クールダウン）
- 確かめられないもの（一覧が無い・古い、レジストリに届かない、ハッシュが合わない、公開日時が分からない）

止めた・外したことは kanmond に知らせ、通知と履歴（`kanmonctl web`）に残します。誰が頼んだか（npm・pip のプロセスと、その親。Claude Code・Codex から起動された npm かどうか）も記録します。

## 使い方

```bash
# 1. guard は導入スクリプト・パッケージで入り、専用ユーザーで常駐します（127.0.0.1:18873）
kanmonctl guard status          # 動いているか、一覧の件数、自分の設定

# 2. 自分の npm・pip を guard に向ける（sudo なしで。~/.npmrc と pip.conf を書き換え、前のファイルは控えを取る）
kanmonctl guard setup
kanmonctl guard setup --dry-run # 書き換えた後の中身を見るだけ
kanmonctl guard setup --uv      # uv も向ける（uv.toml に proxy-index を書く。試験的。v0.5.15）
kanmonctl guard setup --yarn    # yarn 2 以降も向ける（~/.yarnrc.yml に書く。v0.5.18）
kanmonctl guard setup --bundler # bundler と gem も向ける（~/.bundle/config と ~/.gemrc に書く。v0.5.19）

# 3. 迂回の見張り（G1・G2）を使うなら、kanmond の設定で [guard] enabled = true にして再起動

# 急いで入れたいとき（公開直後の版など）：最長 60 分の素通し（root だけ）
sudo kanmonctl guard pause 15m
sudo kanmonctl guard resume

# やめるとき（前の値に戻す）
kanmonctl guard remove
```

止められると、npm は `403 Forbidden` か `notarget`（その版が見えない）、pip は「見つからない」になります。理由は通知と次で分かります。

```bash
npm view <名前> _kanmonGuard       # パッケージ情報から外した版と理由
kanmonctl web                      # 履歴（network.kind = package）
```

## 仕組み

```mermaid
flowchart LR
  NPM["npm・pip"] -->|"registry=http://127.0.0.1:18873/npm/<br/>index-url=…/pypi/simple/"| G["kanmon guard<br/>（専用ユーザー）"]
  G -->|"https・TLS 検証あり"| R["registry.npmjs.org<br/>pypi.org・files.pythonhosted.org"]
  MS[("悪性パッケージの一覧<br/>kanmond が毎日取得・署名確認")] --> G
  G -->|"判定（送信元ポート付き）"| K["kanmond"]
  K --> N["通知・履歴<br/>G3・G3m・G3n・G4・G5"]
  K -. "直接つないだ（迂回）" .-> G1["G1"]
```

| 道筋 | guard がすること |
|---|---|
| npm のパッケージ情報（packument） | 上流から完全な情報を取り、止める版を `versions` から消す。`latest` は残った版の最新の正式版に付け替える。tarball の URL は書き換えない（ロックファイルに `https://registry.npmjs.org/…` のまま残る）。全版が消えたら 403 |
| npm の tarball | 版をもう一度判定する（ロックファイルで版が固定されていても止める）。上流から取り、`dist.integrity`（sha512。古い版は sha1 の `shasum`）と照合してから返す |
| PyPI の索引（`/pypi/simple/<名前>/`） | PEP 691（JSON）を上流から取り、止めるファイルを消す。ファイルの URL を guard に向け直す。JSON を受けない古い pip には PEP 503 の HTML で返す |
| PyPI のファイル | 索引にある（ファイル名と sha256 が両方一致する）ものだけ。版を判定し直し、sha256 と照合してから返す |
| `npm audit` の問い合わせ | そのまま中継する（判定には使わない） |

- 待ち受けは 127.0.0.1 だけです。Host ヘッダーが 127.0.0.1・localhost 以外の要求は断ります（DNS の付け替えで外のページから使われないため）
- TLS は開きません。端末に独自の認証局を入れることも、システム拡張を入れることもしません。上流へは検証付きの https でつなぎます（社内の代理 `HTTPS_PROXY` は使います）
- kanmond（root）とは別のプロセスで、権限なしの専用ユーザー（macOS `_kanmonguard`、Linux `kanmon-guard`）で動きます。外から来るパッケージ情報を root に読ませないためです
- 判定に外のサービスは使いません。外に依存するのは公開データ（OpenSSF・レジストリ）と kanmon-data の配布だけで、配布物は署名で確かめます

### 判定の順

1. 既知の悪性パッケージの一覧に載る版 → 止める（`malicious`。素通し中も止める）
2. 公開日時が分からない版 → 止める（`no_time`）
3. 公開からクールダウン（既定 3 日）未満の版 → 止める（`cooldown`）

一覧が無い・7 日より古いときは、すべての要求を止めます（`unverifiable`、503）。ハッシュが合わないときも止めます（`hash_mismatch`、502）。レジストリに届かないとき（名前が引けない・つながらない・時間切れ・上流の 5xx・429）も止めますが、理由は `unreachable`（503）として分け、通知は G3n（+30、notice）と軽くします。ネットワークが切れている間に続けて止めたものは、通知を 1 件にまとめます（履歴には 1 件ずつ残ります）。TLS の失敗（証明書を確かめられない等）は `unverifiable` のままです（v0.5.21）。どちらも素通しでは通りません（一覧が古いときは、素通しの間だけ手元の一覧で照合を続けます）。

### 一時的な素通し

`sudo kanmonctl guard pause 15m` は、root の持ち物のファイル（macOS `/var/run/kanmon-guard.pause`、Linux `/run/kanmon/guard.pause`）に期限を書きます。guard は、root の持ち物で、ほかの人が書けず、リンクでないファイルだけを信じ、期限は最長 60 分に切り詰めます。権限なしで素通しにできると、マルウェアにも止められてしまうためです。素通しが始まると G4 で知らせます。

## kanmond に送るもの

guard は判定ごとに 1 行の JSON を kanmond の guard 用ソケット（macOS `/var/run/kanmond.guard.sock`、Linux `/run/kanmon/guard.sock`）へ送ります。kanmond は guard のユーザーと root からの接続だけを受け、1 行の長さ（4 KiB）と 1 秒あたりの件数（200）に上限を置きます。

kanmond は、判定に付いた送信元ポートから guard へつないだプロセスを引き、`process.*`（親子の `process.parent_chain`・`process.ancestors` を含む）を付けてイベントにします。npm は 1 秒足らずで終わるので、guard は新しい接続から最初の要求が来た時点で（判定の前に）その送信元ポートを kanmond に知らせ、kanmond が頼んだプロセスと親を探して情報を取っておくのを待ってから応答します（v0.5.12。待つのは新しい接続ごとに最大 300 ms で、実際は macOS で 50〜100 ms、Linux で数 ms。kanmond が動いていない・返事が無いときは待たずに進みます）。頼んだプロセスは応答を待っている間は終わらないので、すぐ終わる npm でも引けます。プロセスが判定の前に終わっていても、取っておいた情報から名前と親の並びを付けます。探し方は、macOS は `netstat -anv` の `process:pid` の列、Linux は /proc の接続の一覧です。引けなかったときは、プロセスの欄を空のまま記録し、理由を kanmond.log に残します（起動から 20 回まで）。kanmond の起動直後（脅威インテルの読み込み等の 20 秒ほど）は知らせをすぐに扱えないため、その間の要求は引けないことがあります。

| 判定（`kanmon.guard.decision`） | いつ | ルール |
|---|---|---|
| `block` | 止めた（tarball・ファイル、または全版を外したパッケージ情報） | G3（+60）。悪性なら G3m（+40）で critical。レジストリに届かずに止めたもの（`unreachable`）は G3 ではなく G3n（+30） |
| `filter` | パッケージ情報から悪性の版だけを外した（ほかの版は入れられる） | G5（+30） |
| `allow` | 通した tarball・ファイル（素通し中は reason が `paused`） | なし（info で記録） |
| `pause` | 素通しが始まった（`network.kind = guard`） | G4（+30） |
| `recheck` | 以前通した版が、悪性の一覧の更新で後から当たった（kanmond が出す。下の「後から悪性と分かった版」） | G6（+100）で critical |

クールダウンでパッケージ情報から版を外したことは、日常的に起きるので知らせません（tarball を直接頼まれて止めたときは G3）。

## uv（proxy-index、試験的。v0.5.15）

uv の proxy-index（プレビュー機能）を使い、`uv.lock` には元の URL（`https://pypi.org/simple`・`https://files.pythonhosted.org/packages/…`）を残したまま、取得だけを guard に向けます。ほかの環境・CI でも同じ uv.lock をそのまま使えます。

```toml
# ~/.config/uv/uv.toml（kanmonctl guard setup --uv が書く）
preview-features = ["proxy-index"]

[[proxy-index]]
name = "kanmon-guard"
url = "http://127.0.0.1:18873/uv/simple/"
artifact-base-url = "http://127.0.0.1:18873/uv/packages/"
proxy-for = "https://pypi.org/simple/"
```

- **索引**（`/uv/simple/<名前>/`）：pip と同じく止める版を消し、ファイルの URL を `/uv/packages/<files.pythonhosted.org の /packages/ 以降>` に向け直す（uv は artifact-base-url の下の URL しか受け付けず、uv.lock には上流の URL として書く。uv 0.14 で確認）
- **配布ファイル**（`/uv/packages/<パス>`）：上流の同じパスのファイルを、索引に同じ URL で載っているか確かめ、判定し、sha256 と照合してから返す。uv は uv.lock があると索引を見ずに取りに来るので、**ロック済みの悪性の版はここで止まる**
- **HEAD** は 405 を返す（uv は GET に切り替える）
- setup は、手元の uv が proxy-index を読めるかを一時的な設定で確かめてから書く。読めない版（uv 0.13.0 以前で確認）には書かずに更新を案内する
- uv のキャッシュ：guard は `Cache-Control: no-store` で返し、止めた版はキャッシュがあっても取り直しに来て止まることを uv 0.14 で確かめた。ただし uv の版によって変わりうるので、気になる版は `uv cache clean <名前>`【要検証：uv の版ごとの違い】
- 対象は PyPI（`proxy-for = https://pypi.org/simple/`）だけ。プロジェクトの pyproject.toml に別の索引（`[[tool.uv.index]]`）を書いたものは guard を通らない

## pnpm・yarn・bun（v0.5.18）

npm 以外の npm のツールも、パッケージ情報は guard から取ります（pnpm・bun・yarn 1 は `~/.npmrc` の `registry=` を、yarn 2 以降は `~/.yarnrc.yml` の `npmRegistryServer` を読む）。ただし tarball の取り方がツールで違います。guard はパッケージ情報の tarball の URL を `registry.npmjs.org` のまま返しています（ロックファイルに guard の URL を残さないため）。npm はこれを取得先に置き換えますが、ほかのツールはそのまま取りに行き、guard を迂回します。

| ツール | パッケージ情報 | tarball | ロックファイル |
|---|---|---|---|
| npm | guard | guard（取得先に置き換える） | `registry.npmjs.org` のまま |
| pnpm | guard | guard（guard が URL を向け直す） | URL を書かない |
| yarn 2 以降 | guard | guard（guard が URL を向け直す） | URL を書かない |
| bun | guard | レジストリへ直接（G1t） | URL を書かない |
| yarn 1 | guard | `registry.yarnpkg.com` へ直接（G1t） | `registry.yarnpkg.com` の URL |

- **pnpm と yarn 2 以降**：guard は要求の User-Agent（`pnpm/…`、yarn 2 以降は `got (…)`）を見て、そのツールにだけ tarball の URL を guard の `/npm/` に向け直して返します。取得先から組み立てた URL と同じ形なので、どちらもロックファイルに URL を書きません（pnpm 10.28・12.31、yarn 4.12・4.19 で確認）。ロックファイルで版が固定されていても、tarball を渡す前に判定とハッシュの照合をします
- **yarn 2 以降の設定**：`kanmonctl guard setup --yarn` が `~/.yarnrc.yml` に `npmRegistryServer` と、`unsafeHttpWhitelist` の 127.0.0.1 を書きます（yarn は http の取得先を、ここに載った名前にしか許しません）。足した行には `# kanmon guard` の印を付け、`remove` はその行だけを外して前の値に戻します。プロジェクトの `.yarnrc.yml` に `npmRegistryServer` があると、そちらが使われます（`setup`・`status` が注意を出します）
- **bun と yarn 1**：guard が URL を向け直すと、ロックファイルに `http://127.0.0.1:…` を書いてしまいます（guard の無い人や CI がそのロックファイルで取れなくなる）。そのため向け直していません。止める版はパッケージ情報から外すので入れられませんが、tarball のハッシュの照合・通した版の記録（G6）・ロックファイルで固定された版の止めは効きません。kanmond の `[guard] enabled = true` のとき、tarball の直接の取得を **G1t**（+30）で記録します（迂回とは見分けられないので、G1 より低い点）

## RubyGems（bundler・gem、v0.5.19）

bundler と gem は、どちらも compact index で取得します（bundler 4.0・RubyGems 3.5 で確認）。guard は `/rubygems/` の下で次のように扱います。

| パス | 中身 | guard の扱い |
|---|---|---|
| `/versions` | 全 gem の版の一覧（約 25 MB。2 回目からは Range と ETag の差分） | 中身を変えずに中継する（Range・If-None-Match を上流へ渡し、206・304・ETag を返す） |
| `/info/<名前>` | 版ごとの依存・sha256・公開日時 | 止める版（悪性・公開から日が浅い・公開日時が分からない）の行を外す |
| `/gems/<名前>-<版>.gem` | 本体 | `/info` の公開日時で判定してから、`/info` の sha256 と照合して渡す |
| `/quick/Marshal.4.8/…`・`/specs.4.8.gz` 等 | gemspec と一覧 | 中継する（本体ではないので、入れる段階の `/gems/` で止める） |

- **設定**：`kanmonctl guard setup --bundler` が、`~/.bundle/config` に rubygems.org の mirror（`bundle config set --global mirror.https://rubygems.org …` と同じ形）を、`~/.gemrc` の `:sources:` に guard を書きます。`:sources:` の rubygems.org は guard に替え、元の値を印（`# kanmon guard: …`）に残すので、`remove` で戻ります。`:sources:` が 1 行の形（`[..]`）のときは書き換えずに手順を出します
- **ロックファイル**：mirror なので、Gemfile.lock には `remote: https://rubygems.org/` が残ります（guard の URL は残りません）
- **止まり方**：止める版は `/info` から外れるので、`bundle lock`・`gem install` は「見つからない」で止まります。Gemfile.lock で版が固定されていても、bundler は版の一覧に無いものとして入れません。`.gem` を直接頼んだときは 403 です
- **`/info` の中身の sha-256**：rubygems.org は `/info` に中身の sha-256（`repr-digest`）を付けます。guard は中身を変えるのでこれを返しません（返すと bundler が「checksum が合わない」と止まります）。`/versions` に載っている確認用の値とも合わなくなりますが、bundler・gem の動きは変わりません（確認済み）。代わりに、返した中身の MD5 を ETag として付けます（bundler 1.x は ETag を中身の MD5 と照らし、合わなければ止まるため。macOS 標準の bundler 1.17.2）
- **名前**：RubyGems は大文字と小文字で別の gem ですが、悪性の一覧の照合は大文字小文字を区別しません（ロックファイルの照合と同じ。止める側に倒れる）
- **対象**：Gemfile の `source "https://rubygems.org"` だけです。ほかの `source`（社内の gem サーバー等）と `git:`・`path:` の依存は guard を通りません

## 後から悪性と分かった版（v0.5.16）

悪性の一覧に載るのは、見つかって報告されてからです。公開直後の版を待つ（クールダウン）のをすり抜けて通した版が、後から一覧に載ることがあります。ロックファイルの照合（v0.5.12）は一覧の更新のたびに照合し直しますが、`npx`・`uvx`・グローバルな導入（`npm i -g`・`pip install --user`）のようにロックファイルが残らない取得は、そこでは拾えません。

そこで kanmond は、guard が実際にファイルを渡した判定（`allow`。素通し中の `paused` も含む。パッケージ情報だけの取得は含めない）を、エコシステム・正規化した名前・版ごとに 1 件として記録します（最初と最後に通した時刻、回数、頼んだプロセス）。悪性の一覧の本体か署名が置き換わったら（30 秒ごとに確かめる）、そのときだけ一覧を読み込んで全件を照合し、新しく当たったものだけを G6 で知らせます。同じ当たりは毎日は知らせません（一覧から外れて、また載ったら知らせる）。1 回の照合で 1 件ずつ知らせるのは 50 件までで、残りはまとめて 1 件にします。

- 記録は `data_dir/guard-seen.json`。最後に通してから `[guard] seen_days`（既定 180）日たったものと、5 万件を超えた古いものは消します
- 記録の件数と、後から当たった件数は `kanmonctl guard status` に出ます（kanmond に聞けるとき）
- 知らせるだけで、入っているものを消したりはしません。通知の本文の日時と頼んだプロセスから入れた場所を探し、消して、認証情報の入れ替えを検討してください
- 記録を始める前（v0.5.15 以前）に通した版と、guard を通さずに入れたものは対象外です（後者はロックファイルの照合と G1 で補います）

## 迂回の見張り（kanmond の `[guard] enabled = true` のとき）

- **G1**（+60）：npm・pnpm・yarn・pip の本体か配下が、`registry.npmjs.org`・`pypi.org`・`files.pythonhosted.org` へ直接つないだ。`--registry` の指定、プロジェクトの `.npmrc`、環境変数での上書き、設定の書き換えで起きます。宛先の名前は DNS・SNI の観測で付けるので、名前が分からない接続（社内の代理の中を通るもの等）には当たりません。また、kanmond は接続の一覧を一定の間隔（既定 0.5 秒）で見るので、1 秒に満たずに終わる直接の取得（小さな `npm install` 等）は捉えられないことがあります（Mac の実機で確認。止めるのは guard 自身の判定なので、こちらはこの限界を受けません）
- **G1u**（+60、v0.5.15）：uv を guard に向けた（誰かの `uv.toml` に guard の proxy-index がある）のに、uv の本体か配下が `pypi.org`・`files.pythonhosted.org` へ直接つないだ。`--index` の指定、設定の書き換え、proxy-index を読めない古い uv で起きる。uv を向けていなければ当たらない（G1 は uv を対象外のまま）
- **G1r**（+60、v0.5.19）：bundler・gem を guard に向けた（`~/.bundle/config` の mirror か `~/.gemrc` の `:sources:` が guard）のに、ruby（bundle・gem）が `rubygems.org` へ直接つないだ。mirror の外の source、`--source` の指定、設定の書き換えで起きる
- **G1t**（+30、v0.5.18）：bun が `registry.npmjs.org` へ、yarn が `registry.yarnpkg.com` へ直接つないだ（tarball の直接の取得。上の「pnpm・yarn・bun」）。yarn 2 以降の既定の取得先も `registry.yarnpkg.com` なので、`setup --yarn` をしていない yarn 2 以降の迂回もここに入ります
- **G2**（+30）：`~/.npmrc` の `registry=`・pip.conf の `index-url`・`uv.toml` の guard の proxy-index・`~/.yarnrc.yml` の `npmRegistryServer`・`~/.bundle/config` の rubygems.org の mirror・`~/.gemrc` の `:sources:` が guard 以外に変わった、または guard の行が消えた（居座りの走査で読む。既定 1 時間ごと）

`npm publish`・`npm login` は guard を通らないので、レジストリへ直接行ってください（G1 が出ます）。

## CI（GitHub Actions、v0.5.20）

CI のジョブの中で guard を立ち上げ、そのジョブの `npm ci`・`pip install`・`bundle install` などを通します。手元の kanmond は要りません（判定は guard だけで完結し、止めたものはジョブの Summary と注記に出します）。

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: zephel01/kanmon/action/guard@<コミットの SHA>   # 入れる手順より前に置く
      - run: npm ci
      - run: pip install -r requirements.txt
      - uses: zephel01/kanmon/action/guard-report@<コミットの SHA>
        if: always()                                       # 止めて失敗したときも Summary を出す
```

- **guard** が行うこと
  - リリースの `kanmon-guard-<版>-x86_64-linux.tar.gz` を取り、`gh attestation verify` で kanmon の `release.yml` が作ったものかを確かめてから使う（確かめられなければ止める）
  - 悪性の一覧を kanmon-data から取る。署名は kanmon-guard に埋め込んだ公開鍵で確かめる（合わない・7 日より古ければ、すべて止める）
  - 127.0.0.1 で guard を立ち上げ、このジョブの取得先を guard に向ける：`npm_config_registry`（npm・pnpm・npx。yarn 1・bun もパッケージ情報はここから取る）、`YARN_NPM_REGISTRY_SERVER` と `YARN_UNSAFE_HTTP_WHITELIST`（yarn 2 以降）、`PIP_INDEX_URL`（pip）、ランナーの `~/.bundle/config` の mirror（bundler）と `~/.gemrc` の `:sources:`（gem。既に `:sources:` があれば書き換えない）。uv は `ecosystems` に `uv` を足したときだけ（`UV_CONFIG_FILE` の proxy-index。試験的）
  - ロックファイルの取得先は元のまま（手元の guard と同じ）。ロックファイルで固定した版も、渡す前に判定とハッシュの照合をする
- **guard-report** が行うこと：止めたものを表にしてジョブの Summary に出し、1 件ずつ `::error` の注記にする。guard を止める。止めたものがあればステップを失敗にする（`fail-on-block: "false"` で失敗にしない）

| guard の入力 | 既定 | 意味 |
|---|---|---|
| `version` | `latest` | 使う kanmon-guard の版（0.5.20 以降） |
| `cooldown-days` | `3` | 公開からこの日数より新しい版を止める（0 で無効） |
| `ecosystems` | `npm,pip,yarn,bundler,gem` | guard に向けるもの（`uv` は足したときだけ） |
| `port` | `18873` | 待ち受けのポート（127.0.0.1） |
| `token` | `github.token` | リリースの取得と証明の確かめに使う |

- `uses:` はタグではなくコミットの SHA で固定してください（Action 自体の差し替えを防ぐため）
- 今は Linux（x86_64）のランナーだけです。macOS・Windows のランナーでは失敗にします
- 守るのは「取得先の設定に従うツール」の取得だけです。`--registry` などで直接レジストリを指定した取得、`curl` での取得、ビルド中のスクリプトの通信は見ません（ジョブの通信の監視は今は入れていません）
- クールダウンで止まった版は、日がたてば通ります。急ぎの修正版を入れたいときは、その手順だけ `cooldown-days: "0"` の別のジョブにするか、guard の前で入れてください（悪性の一覧の照合も外れます）

## 対象外

- **uv の既定の設定**：`guard setup --uv` を使わない限り、uv は対象外（pip.conf の `index-url` を uv に読ませると、uv.lock に代理の URL が残るため）。ロックファイルの照合（v0.5.12）で守る
- **guard を通さずに入れたもの**：後から悪性と分かっても G6 にはならない（記録が無いため）。ロックファイルの照合で補う
- bun・yarn 1 の tarball（パッケージ情報だけが guard を通る。上の「pnpm・yarn・bun」）
- bun の `bunfig.toml` の取得先（`~/.npmrc` を読むので、`bunfig.toml` で別の取得先を書いた場合は guard を通らない）
- Gemfile の rubygems.org 以外の `source`・`git:`・`path:` の依存
- Go・Composer・crates.io・コンテナ・Git や URL を直接指定した依存
- 設定を無視して直接つなぐツール（G1 で知らせるだけで、止めはしません。止めるのは eBPF・Network Extension の段階）

## guard の起動引数

設定ファイルは使いません（kanmond の設定にはトークン等が入りうるので、権限なしの guard には読ませない）。変えるときは launchd の plist（`/Library/LaunchDaemons/com.kanmon.guard.plist`）か systemd のユニット（`kanmon-guard.service`）の引数を変えます。

| 引数 | 既定 | 意味 |
|---|---|---|
| `--listen` | `127.0.0.1:18873` | 待ち受け（ループバックだけ） |
| `--cooldown-days` | 3 | 公開からこの日数より新しい版を止める（0 で無効） |
| `--mal-file` | macOS `/Library/Application Support/kanmon/mal/mal.kmal.gz`、Linux `/var/cache/kanmon/mal/mal.kmal.gz` | 悪性パッケージの一覧（`.minisig` も読む。1 分ごとに更新を確かめる） |
| `--mal-pubkey` | 埋め込み | 一覧の署名の公開鍵 |
| `--mal-max-age-days` | 7 | 一覧がこれより古ければすべて止める |
| `--events-socket` | 上記 | kanmond の guard 用ソケット（空文字で送らない） |
| `--pause-file` | 上記 | 素通しのファイル |
| `--work-dir` | 一時ディレクトリ | 取得中のファイルを置く場所（作ってすぐ名前を消す） |
| `--max-meta-mb` / `--max-file-mb` | 200 / 500 | パッケージ情報・tarball の上限【要検証：実在の大きいもので調整】 |
| `--workers` | 16 | 同時に扱う要求の数 |
| `--decisions-log` | なし | 判定を 1 行 1 件の JSON で追記するファイル（CI の Action が使う。v0.5.20） |

パッケージ情報は 5 分だけ覚えます（合計 512 MiB まで）。
