# nodewatch — 遠隔拠点装置の停止通知 (AlmaLinux 9)

遠隔拠点の装置が停止したことを検知して、管理者へメール
(と任意で Slack 等の Webhook)で通知する常駐プログラムです。
監視方式は次の 3 つで、1 つのプロセスで同時に動きます。

| 方式 | 対象 | 停止と判定する条件 |
|---|---|---|
| ping 監視 | グローバル / VPN で直接届く装置 | fping が **連続 N 回**無応答 (誤報防止) |
| ビーコン監視 | 毎秒 I'm Alive を送ってくる装置 | 最後の受信から **timeout 秒**以上届かない |
| ファイル監視 | 既存の受信プログラム (UECS cnd 受信など) が更新するファイル | ファイルの更新時刻 (mtime) が **timeout 秒**以上変わらない |

- 復旧したときは停止時間を付けて復旧通知を送ります。
  停止が続いている間は一定間隔で再通知します。
- 数秒の間に起きたイベントは 1 通のメールにまとめます。
  拠点ごと落ちてもメールが大量に届くことはありません。
- メール末尾に「現在停止中の装置一覧」を付けます。
- nodewatch 自身の起動・停止も通知します。
  サーバの再起動などに気付けます。
- Python 3.9 の標準ライブラリだけで動きます。
  fping は EPEL から入れます。
  fping が無い場合は ping コマンドを並列に実行して代わりにします。

## ファイル

| ファイル | 内容 |
|---|---|
| `nodewatch.py` | 監視デーモン本体 |
| `nodewatch.conf` | 設定ファイルのサンプル (`/etc/nodewatch/` に配置) |
| `nodewatch.service` | systemd ユニット |
| `install.sh` | インストールスクリプト |
| `nodewatch-beacon.py` | ビーコン送信側 (Linux 装置用・動作試験用) |

## インストール

```bash
tar xzf nodewatch.tar.gz && cd nodewatch
sudo ./install.sh
sudo vi /etc/nodewatch/nodewatch.conf            # 監視対象・メール設定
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

- 更新時刻・inode・サイズのどれかが変われば「更新あり」とみなします。
  同じ内容で上書きする方式でも、
  一時ファイルを作って rename する方式でも検知できます。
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
