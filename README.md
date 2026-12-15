# nodewatch — 遠隔拠点装置の停止通知 (AlmaLinux 9)

遠隔拠点の装置が停止したことを検知して、管理者へメールや Slack で通知する常駐プログラムです。
監視方式は次の 3 つで、1 つのプロセスで同時に動きます。

| 方式 | 対象 | 停止と判定する条件 |
|---|---|---|
| ping 監視 | グローバル / VPN で直接届く装置 | fping が **連続 N 回**無応答 (誤報防止) |
| ビーコン監視 | 毎秒 I'm Alive を送ってくる装置 | 最後の受信から **timeout 秒**以上届かない |
| ファイル監視 | 既存の受信プログラム (UECS cnd 受信など) が更新するファイル | ファイルの mtime / ctime が **timeout 秒**以上変わらない |

- 停止と判定しても、すぐ (既定 60 秒以内) に復旧したものは通知しません (誤報防止)。
- 監視対象に親子関係を付けると、「ノード停止 (DOWN)」と「ノードは生きているのにデータだけ止まった故障 (FAULT)」を区別して通知します。
- 復旧したときは停止時間 (最後に生存を確認した時刻から) を付けて復旧通知を送ります。
  停止が続いている間は一定間隔で再通知します。
- 数秒の間に起きたイベントは 1 通のメールにまとめます。
  拠点ごと落ちてもメールが大量に届くことはありません。
- メール末尾に「現在停止中の装置一覧」を付けます。
- 対象ごとに通知先 (メールアドレス・Slack チャンネル) を設定できます。宛先グループも使えます。
- nodewatch 自身の起動・停止も通知します。
  サーバの再起動などに気付けます。
- Python 3.9 の標準ライブラリだけで動きます。
  fping は EPEL から入れます。
  fping が無い場合は ping コマンドを並列に実行して代わりにします。

## ファイル

| ファイル | 内容 |
|---|---|
| `nodewatch.py` | 監視デーモン本体 |
| `nodewatch.conf` | 設定ファイルのサンプル (`/usr/local/etc/nodewatch/` に配置) |
| `nodewatch.service` | systemd ユニット |
| `install.sh` | インストールスクリプト |
| `nodewatch-beacon.py` | ビーコン送信側 (Linux 装置用・動作試験用) |

## インストール

```bash
tar xzf nodewatch.tar.gz && cd nodewatch
sudo ./install.sh
sudo vi /usr/local/etc/nodewatch/nodewatch.conf  # 監視対象・メール設定
sudo /opt/nodewatch/nodewatch.py --check-config  # 設定確認
sudo /opt/nodewatch/nodewatch.py --test-mail     # テストメール
sudo systemctl enable --now nodewatch
journalctl -u nodewatch -f                       # ログ
/opt/nodewatch/nodewatch.py --status             # 現在の状態一覧
```

`install.sh` は次の作業を行います。

- fping の導入 (EPEL)
- 専用ユーザ `nodewatch` の作成
- `/opt/nodewatch` へのファイル配置
- systemd への登録
- firewalld でビーコン用 UDP ポートを開放

メールは既定で `localhost:25` (postfix) に渡します。
postfix を使わない場合は `[mail]` に外部 SMTP を設定してください 
(587+STARTTLS、または 465+SSL、認証あり)。

## 監視対象の書き方

```ini
[ping:ku-top]          ; ping 監視
host = 10.10.0.20
site = 九大拠点
fail_threshold = 3        ; 省略時は [general] ping_fail_threshold

[beacon:miyazaki-plc01]      ; ビーコン監視 (ID で識別)
id = miyazaki-plc01
site = 宮崎拠点
timeout = 5

[beacon:nagoya-sensor01]  ; ビーコン監視 (ID を送れない機器は送信元IPで識別)
source = 10.30.0.50
timeout = 10
```

ping の停止検知にかかる時間は、
おおよそ `check_interval × fail_threshold` です 
(既定は 10 秒 × 3 = 約 30 秒)。

## 親子関係: ノード停止 (DOWN) と故障 (FAULT) の区別

UECS ノードの場合、状況によって原因が変わります。

| 状況 | 意味 |
|---|---|
| cnd が届かない | ノードが死んでいる (停止) |
| cnd は届くのに観測データが届かない | センサーなどの故障 |

`parent` で親子関係を付けると、この 2 つを区別して通知します。

```ini
[ping:HOUSE7-sw]                    ; L2 スイッチ
host = 192.168.120.1

[file:HOUSE7-m302n04-cnd]           ; ノードの生存 (cnd)
path = /var/www/ysl/html/ramdisk/7-1-1-29-192.168.120.177-cnd.dat
timeout = 60
parent = ping:HOUSE7-sw

[file:HOUSE7-m302n04]               ; 観測データ
path = /var/www/ysl/html/ramdisk/7-1-1-15-192.168.120.177-InAirHumid.dat
timeout = 300
parent = file:HOUSE7-m302n04-cnd
```

| 止まったもの | 通知 |
|---|---|
| 観測データだけ (cnd は届いている) | **[FAULT]** HOUSE7-m302n04 ... parent ...-cnd is alive |
| cnd (スイッチは生きている) | **[DOWN]** HOUSE7-m302n04-cnd<br>「Affected」に影響を受ける子 (観測データ) の一覧が付きます<br>子の分は通知しません |
| スイッチ | **[DOWN]** HOUSE7-sw<br>「Affected」に配下のノードとデータの一覧が付きます<br>配下の分は通知しません |

- `parent` は `種類:名前` (`ping:` `beacon:` `file:` + セクション名) で書きます。
  カンマ区切りで複数書くと、どれか 1 つでも止まっていれば子は判定しません。
- 何段でも組めます。
  未定義の親や循環した参照は、起動時にエラーになります。
- 親が止まっている間、子の状態は **UNREACH** (到達不能) になり、通知されません。
- 親が復旧した後も、子は自分の `timeout` の時間だけ様子を見ます。
  データが戻ってこなければ FAULT として通知します。
- FAULT と DOWN のどちらで通知するかは `role` で決まります。

  | role | 止まったときの通知 |
  |---|---|
  | `node` (生存確認) | DOWN |
  | `data` (観測データ) | 親が生きていれば FAULT |

  省略時は次のように決まるので、UECS の構成 (スイッチ → cnd → データ) なら書く必要はありません。
  - ping は `node`
  - 親があって子のないファイル・ビーコンは `data`
  - それ以外は `node`
- `--check-config` で各対象の parent と role を、`--status` で FAULT / UNREACH の状態を確認できます。
- Slack では FAULT に ⚠️ のアイコンが付きます。
  `events` では DOWN として扱われます。

## 誤報を減らす仕組みと timeout の決め方

### すぐ戻ったものは通知しない (`notify_delay`)

停止と判定したあと、`notify_delay` 秒 (既定 60 秒) 待ちます。

- その間に復旧したら、停止通知も復旧通知も送りません。
  ログに `SUPPRESSED` として、そのとき何秒途絶えていたかを残すだけです。
- 待っても停止したままなら、停止を通知します。

```ini
[general]
notify_delay = 60          ; 全対象の既定値。0 で即時通知 (v1.3 以前の動き)

[ping:core-router]
host = 203.0.113.1
notify_delay = 0           ; 対象ごとに変えられる (重要な機器はすぐ知らせる等)
```

停止に気付くまでの時間はおおよそ次のとおりです。

| 方式 | 通知までの時間 |
|---|---|
| ファイル・ビーコン | 最終更新から `timeout` + `notify_delay` |
| ping | `check_interval × fail_threshold` + `notify_delay` |

### 停止時間 (Downtime)

復旧通知の Downtime は、最後に生存を確認した時刻から復旧までの時間です。
生存の確認とは、ping の応答・ビーコンの受信・ファイルの更新のことです。
メールの「Currently down」一覧の「since」も同じ時刻です。

### timeout の決め方 (`--status` の MAXGAP / SUPPR)

ネットワークの混み具合は時間帯で変わるので、短時間の `--watch-file` では最大の空白を測りきれません。
nodewatch は稼働中ずっと、対象ごとに次の 2 つを記録しています。
何日か動かしたあとに `--status` で確認してください。

```
STATE    KIND   TARGET                     SINCE                 TIMEOUT   MAXGAP SUPPR  DETAIL
UP       file   HOUSE7/HOUSE7-m302n10      2026-12-15 08:02:11      180s     131s     2  ...
```

- **MAXGAP**: 起動してから観測された最長の空白 (秒) です。
  通知まで至った本当の停止は含みません。
  `timeout` は MAXGAP より十分大きく (1.5〜2 倍) しておくと安心です。
- **SUPPR**: すぐ戻ったため通知を見送った回数です。
  0 でなければ、その対象の `timeout` が短めです。
  見送った時の空白はログでも確認できます:
  `journalctl -u nodewatch | grep SUPPRESSED`
- **STATE が `DOWN?`**: 停止と判定したが、まだ `notify_delay` の猶予中 (未通知) であることを表します。

記録は nodewatch を再起動するとリセットされます。

## 対象ごとの通知先

各対象に `mail_to` を書くと、その対象の通知はそこへ届きます。
書かなかった対象の通知は `[mail] to` に届きます。
`mail_to` は `[ping:*]` `[beacon:*]` `[file:*]` のどれにも書けます。

```ini
[mail]
to        = admin@example.com     ; 既定の宛先 + 起動・停止などの情報通知
always_to = boss@example.com      ; 全対象の通知を受け取る (任意)

[mail_groups]                     ; 宛先グループ (任意)
kyushu   = ku-it@example.com, yamada@example.com
miyazaki = miyazaki-it@example.com

[ping:ku-top]
host = 10.10.0.20
site = 九大拠点
mail_to = kyushu, vendor@example.net   ; グループ名とアドレスを混在できる

[beacon:miyazaki-plc01]
id = miyazaki-plc01
site = 宮崎拠点
mail_to = miyazaki
```

- 複数の拠点で同時に停止が起きた場合、宛先ごとに「自分の担当分」だけをまとめた 1 通を送ります。
  メール末尾の「現在停止中」一覧も担当分だけになります。
- `always_to` の宛先には、全体をまとめた 1 通が届きます。
- 起動・停止などの情報通知は `to` と `always_to` に届きます。
- グループの中で別のグループ名を参照することもできます。
- 未定義のグループ名を書くと起動時にエラーになります。
  打ち間違いで通知が届かなくなるのを防ぐためです。
- 宛先を確認するには次を使ってください。
  - `--check-config`: 対象ごとの最終的な通知先を一覧表示します。
  - `--test-mail`: 登場するすべての宛先へ、
    そのアドレスに届く対象の一覧を付けたテストメールを送ります。
- `[webhook]` (旧来の全通知 Webhook) には、宛先に関係なく全通知を送ります。

## Slack への通知

Slack アプリの Incoming Webhook を使います。
チャンネルごとに `[slack:名前]` セクションを作り、
宛先として `slack:名前` を書くと、メールアドレスと同じように使えます。

```ini
[slack:ops]
webhook_url = https://hooks.slack.com/services/XXX/YYY/ZZZ

[slack:ku-alert]
webhook_url = https://hooks.slack.com/services/AAA/BBB/CCC
events = DOWN, UP        ; 送る種類を絞る (省略時は全部)

[mail]
to = admin@example.com, slack:ops          ; 既定の宛先に Slack を足す例

[mail_groups]
kyushu = ku-it@example.com, slack:ku-alert  ; グループにも混ぜられる

[ping:ku-top]
host = 10.10.0.20
mail_to = kyushu
```

- `events` に書ける種類は次の 4 つです。
  - `DOWN`: 停止
  - `UP`: 復旧
  - `REMIND`: 停止継続中の再通知
  - `INFO`: 起動・停止などの情報通知
  チャンネルが賑やかになりすぎる場合は、`events = DOWN, UP` のように継続通知を外してください。
- 投稿にはアイコンが付きます。
  停止は 🔴、継続中は 🟠、復旧は 🟢、情報は ℹ️ です。
  本文はメールと同じ内容で、そのチャンネルの担当分だけが載ります。
- メールを先に送り、その後で Slack に投稿します。
  Slack に一時的につながらなくても、メールは遅れません。
- `enabled = no` を書くと、そのチャンネルへの投稿を一時的に止められます。
- `[mail] enabled = no` にすると、Slack だけで運用することもできます。
- `mail_to` の代わりに `notify_to` と書いてもかまいません (意味は同じです)。
- 宛先の確認には `--test-notify` (`--test-mail` と同じ) を使ってください。
  メールと Slack の全宛先へ、届く対象の一覧と通知の種類を付けたテスト通知を送ります。
- Webhook URL は知っている人なら誰でも投稿できるので、設定ファイルの権限 (640) はそのままにしてください。

### Incoming Webhook URL の作り方

1. https://api.slack.com/apps で「Create New App」→「From scratch」を選び、アプリを作ります。
2. 「Incoming Webhooks」を On にします。
3. 「Add New Webhook to Workspace」を押し、投稿先のチャンネルを選びます。
4. 発行された URL を `webhook_url` に貼ります。

チャンネルを増やすときは、3 を繰り返してください。

## ファイル更新監視 (UECS cnd など)

装置に手を入れずに監視できる方式です。
すでに動いている受信プログラムが ramdisk 上に毎秒書き出すファイルについて、
更新が止まったことを検知します。

```ini
[file:uecs-house1]
path = /mnt/ramdisk/uecs/cnd_192.168.10.21
site = 1号ハウス
timeout = 5               ; 省略時は [general] file_timeout

[file:uecs-house2]
path = /mnt/ramdisk/uecs/house2/*.cnd   ; ワイルドカード可 (一致した中の最新で判定)
timeout = 10
```

- mtime (内容の更新時刻)・ctime (inode の変更時刻)・inode・サイズのどれかが変われば「更新あり」とみなします。
  同じ内容で上書きする方式でも、一時ファイルを作って rename する方式でも検知できます。
- mtime はプログラムから自由に設定できます。
  受信プログラムがパケット内の時刻などを mtime にセットしていると、mtime だけでは更新を見逃します。
  ctime は書き込みのたびに OS が必ず更新し、プログラムからは設定できないので、両方を見ています (v1.3.1 から)。
- 経過時間は監視サーバ内部の単調増加する時計で測ります。
  そのため NTP などで時刻が補正されても誤報は出ません。
- 起動時にファイルが無い場合や、ファイルが古いまま更新されない場合は、
  `startup_grace + timeout` 秒後に「停止」と判定します。
- 稼働中にファイルが消えた場合も「停止」と判定します。
- ファイル監視は 0.5 秒ごとに `stat` するだけなので、
  数百件あっても負荷はほとんどありません。
- `nodewatch` ユーザがそのディレクトリを参照できる権限が必要です。
  権限が足りない場合は「ファイルがありません」と判定されます。
  設定後に `sudo -u nodewatch /opt/nodewatch/nodewatch.py --check-config` 
  を実行して、最終更新時刻が表示されるか確認してください。

### 誤報が出るときの調べ方 (`--watch-file`)

監視対象のファイルが実際にどう更新されているかを観察できます。
設定ファイルは不要です。

```bash
sudo -u nodewatch /opt/nodewatch/nodewatch.py --watch-file /mnt/ramdisk/uecs/cnd_192.168.10.21 --seconds 300
```

```
NOW          GAP      MTIME        CTIME        INODE      SIZE     CHANGED
23:06:48     1.0s     14:46:40.000 23:06:48.864 1237067    43       ctime
...
Summary: 300 changes, gap avg 1.0s / max 3.2s (95%: 1.1s)
  Suggested timeout: at least 9 sec (about 2-3x the maximum gap)
```

- `GAP` は前回の変化からの間隔です。
  時々長い空白がある場合は、`timeout` を最大の空白の 2〜3 倍にしてください。
- `CHANGED` が `ctime` だけの行は、mtime が変わっていない更新です。
  旧版 (v1.3.0 以前) ではこの更新を見逃して誤報になっていました。

## ビーコンの形式 (UDP、既定ポート 9999)

装置側は、次のどれかの形式で毎秒送信してください。

1. **`ALIVE <id>`** — いちばん簡単な形式です。例: `ALIVE miyazaki-plc01`
2. **任意の文字列** (`I'm Alive` など) — ID を含まないので、
   設定の `source` (送信元 IP) で装置を識別します。
3. **JSON** `{"id":"miyazaki-plc01"}`
4. **署名付き JSON** — `[beacon] shared_key` を設定したときは、
   この形式しか受け付けません。

   ```
   {"id":"miyazaki-plc01","ts":<UNIX時刻>,"sig":"<HMAC-SHA256(key, "id|ts") の16進>"}
   ```

   インターネット越しにビーコンを受ける場合は、
   なりすまし対策としてこの形式を推奨します。

送信例:

```bash
# Linux 装置 (bash があれば追加ソフト不要)
while :; do echo "ALIVE miyazaki-plc01" > /dev/udp/<監視サーバIP>/9999; sleep 1; done

# busybox 系
while :; do echo "ALIVE miyazaki-plc01" | nc -u -w1 <監視サーバIP> 9999; sleep 1; done

# 付属スクリプト (署名付きにも対応)
python3 nodewatch-beacon.py --server <監視サーバIP> --id miyazaki-plc01 [--key 共有鍵]
```

次のビーコンは破棄し、ログに警告を出します (同じ内容は 10 分に 1 回まで)。

- 未登録の ID
- 署名が不正なもの
- `source` 指定と送信元 IP が一致しないもの

## 運用上の注意

- **監視サーバ自身の停止は検知できません。** 次のどちらかの併用を推奨します。
  - 起動・停止通知 (`notify_lifecycle`) で気付けるようにしておく
  - 別拠点のサーバやクラウドの外形監視サービスから、この監視サーバを ping 監視する
- 監視サーバ側の回線が切れると、全台「停止」になります。
  そうなったときは、まず監視サーバ側の回線を疑ってください。
- 毎秒ビーコンの場合、`timeout` は 3〜5 秒程度が目安です。
  UDP は数パケット落ちることがあるので、1〜2 秒にすると誤報が増えます。
- 設定を変えたら `systemctl restart nodewatch` を実行してください。
