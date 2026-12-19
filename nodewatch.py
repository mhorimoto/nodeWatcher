#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nodewatch - 遠隔拠点の装置の停止を検知して管理者へ通知する監視デーモン

  1) ping 監視   : fping (無ければ ping) で定期的に死活確認し、
                   連続 N 回無応答で「停止」と判定して通知
  2) ビーコン監視 : 装置が送ってくる UDP ビーコン (I'm Alive) を受信し、
                   一定秒数途絶えたら「停止」と判定して通知
  3) ファイル監視 : 他のプログラム (UECS cnd 受信等) が更新するファイルの
                   mtime / ctime が一定秒数変わらなければ「停止」と判定して通知

いずれも復旧時には復旧通知 (停止時間つき)、停止が続く間は再通知を行う。
停止と判定しても notify_delay 秒以内に復旧したものは通知しない (誤報防止)。
parent で親子関係を付けると、親の停止 (DOWN) と、親は生きているのに子だけが
止まった故障 (FAULT) を区別して通知し、親が止まっている間の子は到達不能
(UNREACH) として通知しない。
途絶 (timeout の一定割合を超えた空白) と通知をイベントログに記録し、--report で
対象別・時間帯別・同時多発の分析ができる。
通知先はメールと Slack (Incoming Webhook)。対象ごとに宛先を指定できる。
Python 3.9 以上 (AlmaLinux 9 標準の python3) の標準ライブラリのみで動作。
"""
import argparse
import configparser
import glob
import hashlib
import hmac
import html
import json
import logging
import os
import queue
import re
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

VERSION = "1.6.1"
DEFAULT_CONF = "/usr/local/etc/nodewatch/nodewatch.conf"
log = logging.getLogger("nodewatch")

UNKNOWN, UP, DOWN, UNREACH = "UNKNOWN", "UP", "DOWN", "UNREACH"
EVENT_TYPES = ("DOWN", "UP", "REMIND", "INFO")


# --------------------------------------------------------------------------
# ユーティリティ
# --------------------------------------------------------------------------
def now():
    return time.time()


def fmt_ts(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else "-"


def fmt_dur(sec):
    sec = int(max(0, sec))
    d, sec = divmod(sec, 86400)
    h, sec = divmod(sec, 3600)
    m, s = divmod(sec, 60)
    if d:
        return "%dd %dh %dm" % (d, h, m)
    if h:
        return "%dh %dm %ds" % (h, m, s)
    if m:
        return "%dm %ds" % (m, s)
    return "%ds" % s


def text_width(s):
    """表示幅 (全角・東アジアの広い文字は 2 と数える)"""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in s)


def pad(s, width):
    """表示幅で左寄せ (日本語を含む表の桁をそろえる)"""
    return s + " " * max(0, width - text_width(s))


def split_list(value):
    return [v.strip() for v in re.split(r"[,\s]+", value or "") if v.strip()]


def normalize_ip(ip):
    # IPv4-mapped IPv6 (::ffff:10.0.0.1) を IPv4 表記に揃える
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


# --------------------------------------------------------------------------
# 監視対象
# --------------------------------------------------------------------------
class Target:
    kind = "?"

    def __init__(self, name, site, desc):
        self.name = name
        self.site = site
        self.desc = desc
        self.state = UNKNOWN
        self.state_since = now()
        self.down_since = None
        self.last_ok = None
        self.last_notified = 0.0
        self.detail = ""
        self.mail_to_spec = ""   # 設定値そのまま (アドレス / グループ名)
        self.mail_to = []        # 解決済みアドレス (未指定なら [mail] to)
        self.created = now()
        self.last_alive = None       # 最後に生存を確認した実時刻 (応答・受信・ファイル更新)
        self.last_alive_mono = None
        self.down_from = None        # 停止の起点 (= 停止判定時点の last_alive)
        self.notify_delay = 0.0      # 停止判定から通知までの猶予 (秒)
        self.pending_event = None    # 猶予中の DOWN 通知
        self.pending_until = None    # 猶予の期限 (monotonic)
        self.notified = False        # 今回の停止を通知済みか
        self.max_gap = 0.0           # 観測された最大の空白 (実際の停止を除く, 秒)
        self.suppressed = 0          # すぐ戻ったため通知を見送った回数
        self.parents = []            # 親の対象 (どれかが止まっていれば、この対象は到達不能)
        self.children = []
        self.up_mono = None          # UP になった時刻 (monotonic)。子の判定猶予に使う
        self.fault = False           # 今回の停止が FAULT (親は生存) として通知されたか
        self.role = "node"           # node: 生存確認 (止まれば DOWN) / data: 観測データ (親が生きていれば FAULT)

    def window(self, cfg):
        """この対象が停止と判定されるまでの時間 (親の復旧直後に子を待つ猶予)"""
        if self.kind == "ping":
            return cfg.check_interval * (self.threshold + 1)
        return self.timeout

    @property
    def label(self):
        return "%s/%s" % (self.site, self.name) if self.site else self.name

    def to_dict(self):
        return {
            "kind": self.kind, "name": self.name, "site": self.site,
            "desc": self.desc, "state": self.state,
            "state_since": self.state_since, "last_ok": self.last_ok,
            "detail": self.detail, "mail_to": list(self.mail_to),
            "last_alive": self.last_alive, "down_from": self.down_from,
            "notify_delay": self.notify_delay, "pending": self.pending_event is not None,
            "max_gap": round(self.max_gap, 1), "suppressed": self.suppressed,
            "parents": ["%s:%s" % (p.kind, p.name) for p in self.parents], "fault": self.fault,
            "role": self.role,
        }


class PingTarget(Target):
    kind = "ping"

    def __init__(self, name, site, desc, host, threshold):
        super().__init__(name, site, desc)
        self.host = host
        self.threshold = threshold
        self.fails = 0
        self.rtt = None

    def to_dict(self):
        d = super().to_dict()
        d.update(host=self.host, fails=self.fails, rtt_ms=self.rtt)
        return d


class BeaconTarget(Target):
    kind = "beacon"

    def __init__(self, name, site, desc, bid, sources, timeout):
        super().__init__(name, site, desc)
        self.bid = bid
        self.sources = sources
        self.timeout = timeout
        self.last_src = None
        self.last_seen_mono = None
        self.count = 0

    def to_dict(self):
        d = super().to_dict()
        d.update(id=self.bid, sources=sorted(self.sources),
                 timeout=self.timeout, last_src=self.last_src, count=self.count)
        return d


class FileTarget(Target):
    kind = "file"

    def __init__(self, name, site, desc, path, timeout):
        super().__init__(name, site, desc)
        self.path = path              # glob パターン可 (一致した中で最新の mtime を見る)
        self.timeout = timeout
        self.sig = None               # 前回の (mtime_ns, ctime_ns, inode, size)
        self.mtime = None             # 最終変更時刻 = max(mtime, ctime) (表示用, 実時刻)
        self.last_change_mono = None  # 更新を確認した時刻 (monotonic)
        self.matched = None

    def probe(self):
        """ファイルを stat して (signature, 最終変更時刻, 一致ファイル名) を返す。無ければ None

        mtime はプログラムが自由に設定できる (パケットの時刻をセットする受信プログラムや
        cp -p / rsync -t 等) ため、それだけでは更新を見逃すことがある。
        ctime は書き込み・置き換えのたびに OS が必ず更新し、プログラムからは設定できない
        ので、両方を見て「どちらかが変われば更新あり」と判定する。"""
        paths = glob.glob(self.path) if glob.has_magic(self.path) else [self.path]
        best = None
        for p in paths:
            try:
                st = os.stat(p)
            except OSError:
                continue
            changed = max(st.st_mtime_ns, st.st_ctime_ns)
            if best is None or changed > best[3]:
                best = ((st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_size),
                        changed / 1e9, p, changed)
        return best[:3] if best else None

    def to_dict(self):
        d = super().to_dict()
        d.update(path=self.path, timeout=self.timeout, mtime=self.mtime, matched=self.matched)
        return d


# --------------------------------------------------------------------------
# 設定読み込み
# --------------------------------------------------------------------------
class Config:
    def __init__(self, path):
        cp = configparser.ConfigParser(interpolation=None,
                                       inline_comment_prefixes=(";", "#"))
        with open(path, encoding="utf-8") as f:
            cp.read_file(f)
        self.cp = cp

        g = cp["general"] if cp.has_section("general") else {}
        gi = lambda k, d: int(g.get(k, d))
        self.log_level = g.get("log_level", "INFO").upper()
        self.check_interval = gi("check_interval", 10)
        self.fail_threshold = gi("ping_fail_threshold", 3)
        self.fping_path = g.get("fping_path", "") or shutil.which("fping") or ""
        self.fping_retries = gi("fping_retries", 1)
        self.fping_timeout_ms = gi("fping_timeout_ms", 500)
        self.ping_workers = gi("ping_workers", 32)
        self.reminder_interval = gi("reminder_interval", 3600)
        self.notify_recovery = cp.getboolean("general", "notify_recovery", fallback=True)
        self.notify_lifecycle = cp.getboolean("general", "notify_lifecycle", fallback=True)
        self.batch_window = float(g.get("batch_window", 5))
        self.startup_grace = gi("startup_grace", 30)
        # 停止と判定してから通知するまで待つ秒数。この間に復旧したら通知しない
        self.notify_delay = float(g.get("notify_delay", 60))
        self.status_file = g.get("status_file", "/run/nodewatch/status.json")
        # イベントログ (--report で分析)。空にすると記録しない
        self.event_log = g.get("event_log", "/var/lib/nodewatch/events.jsonl")
        # 判定時間 (timeout 等) のこの割合を超えた空白を「途絶」として記録する
        self.gap_log_ratio = float(g.get("gap_log_ratio", 0.5))

        b = cp["beacon"] if cp.has_section("beacon") else {}
        self.beacon_enabled = cp.getboolean("beacon", "enabled", fallback=True)
        self.beacon_listen = b.get("listen", "0.0.0.0")
        self.beacon_port = int(b.get("port", 9999))
        self.beacon_timeout = float(b.get("timeout", 5))
        self.file_timeout = float(g.get("file_timeout", 5))
        self.beacon_key = b.get("shared_key", "").encode()
        self.beacon_max_skew = int(b.get("max_clock_skew", 120))

        m = cp["mail"] if cp.has_section("mail") else {}
        self.mail_enabled = cp.getboolean("mail", "enabled", fallback=False)
        self.smtp_host = m.get("smtp_host", "localhost")
        self.smtp_port = int(m.get("smtp_port", 25))
        self.smtp_ssl = cp.getboolean("mail", "ssl", fallback=False)
        self.smtp_starttls = cp.getboolean("mail", "starttls", fallback=False)
        self.smtp_user = m.get("username", "")
        self.smtp_pass = m.get("password", "")
        self.mail_from = m.get("from", "nodewatch@" + socket.getfqdn())
        self.mail_to = split_list(m.get("to", ""))                # 既定の宛先
        self.mail_always_to = split_list(m.get("always_to", ""))  # 全通知を受け取る宛先
        # 宛先グループ  [mail_groups] (別名 [notify_groups])
        #   名前 = アドレス, slack:チャンネル名, 別グループ名 ...
        self.mail_groups = {}
        for gsec in ("mail_groups", "notify_groups"):
            if cp.has_section(gsec):
                for k, v in cp[gsec].items():
                    self.mail_groups[k] = split_list(v)
        # Slack 通知先  [slack:名前]  webhook_url = ..., events = DOWN, UP, REMIND, INFO
        self.slack = {}
        self.subject_prefix = m.get("subject_prefix", "[nodewatch]")

        w = cp["webhook"] if cp.has_section("webhook") else {}
        self.webhook_enabled = cp.getboolean("webhook", "enabled", fallback=False)
        self.webhook_url = w.get("url", "")

        self.ping_targets = []
        self.beacon_targets = []
        self.file_targets = []
        known = {"general", "beacon", "mail", "webhook", "mail_groups", "notify_groups"}
        targets_spec = {}
        targets_delay = {}
        targets_parent = {}
        targets_role = {}
        seen_ids = {}
        for sec in cp.sections():
            if sec in known:
                continue
            s = cp[sec]
            kind, _, name = sec.partition(":")
            name = name.strip()
            site, desc = s.get("site", ""), s.get("description", "")
            targets_spec[sec] = s.get("notify_to", s.get("mail_to", "")).strip()
            targets_delay[sec] = s.get("notify_delay")
            targets_parent[sec] = split_list(s.get("parent", ""))
            targets_role[sec] = s.get("role", "").strip().lower()
            if kind == "slack" and name:
                url = s.get("webhook_url", "").strip()
                if not url:
                    raise ValueError("[%s] webhook_url is missing" % sec)
                evs = {e.upper() for e in split_list(s.get("events", "DOWN, UP, REMIND, INFO"))}
                bad = evs - set(EVENT_TYPES)
                if bad:
                    raise ValueError("[%s] events: unknown event type %s (use %s)"
                                     % (sec, ", ".join(sorted(bad)), ", ".join(EVENT_TYPES)))
                self.slack[name] = {"url": url, "events": evs,
                                    "enabled": cp.getboolean(sec, "enabled", fallback=True)}
            elif kind == "ping" and name:
                host = s.get("host", "").strip()
                if not host:
                    raise ValueError("[%s] host is missing" % sec)
                th = int(s.get("fail_threshold", self.fail_threshold))
                self.ping_targets.append(PingTarget(name, site, desc, host, th))
            elif kind == "beacon" and name:
                bid = s.get("id", name).strip()
                if bid in seen_ids:
                    raise ValueError("duplicate beacon ID '%s' in [%s] and [%s]" % (bid, seen_ids[bid], sec))
                seen_ids[bid] = sec
                srcs = {normalize_ip(x) for x in split_list(s.get("source", ""))}
                to = float(s.get("timeout", self.beacon_timeout))
                self.beacon_targets.append(BeaconTarget(name, site, desc, bid, srcs, to))
            elif kind == "file" and name:
                path = s.get("path", "").strip()
                if not path:
                    raise ValueError("[%s] path is missing" % sec)
                to = float(s.get("timeout", self.file_timeout))
                self.file_targets.append(FileTarget(name, site, desc, path, to))
            else:
                log.warning("ignoring unknown section [%s]", sec)

        # 対象ごとの宛先を解決
        self.mail_to = self.resolve_addrs(self.mail_to, "[mail] to")
        self.mail_always_to = self.resolve_addrs(self.mail_always_to, "[mail] always_to")
        for t in self.ping_targets + self.beacon_targets + self.file_targets:
            sec = "%s:%s" % (t.kind, t.name)
            t.mail_to_spec = targets_spec.get(sec, "")
            d = targets_delay.get(sec)
            t.notify_delay = float(d) if d not in (None, "") else self.notify_delay
            if t.mail_to_spec:
                t.mail_to = self.resolve_addrs(split_list(t.mail_to_spec), "[%s] mail_to" % sec)
            else:
                t.mail_to = list(self.mail_to)
            rc = t.mail_to + self.mail_always_to
            if self.mail_enabled and not rc:
                raise ValueError("[%s] has no recipients (set [mail] to or mail_to)" % sec)
            if rc and not any(self.dest_active(d) for d in rc) and not self.webhook_enabled:
                log.warning("[%s]: none of its recipients is active (mail disabled?), "
                            "notifications for it will not be sent" % sec)
        # 親子関係
        by_sec = {"%s:%s" % (t.kind, t.name): t
                  for t in self.ping_targets + self.beacon_targets + self.file_targets}
        for sec, t in by_sec.items():
            for ps in targets_parent.get(sec, []):
                if ps not in by_sec:
                    raise ValueError("[%s] parent: '%s' is not defined (write it as kind:name, "
                                     "e.g. file:HOUSE7-m302n04-cnd)" % (sec, ps))
                if by_sec[ps] is t:
                    raise ValueError("[%s] parent: a target cannot be its own parent" % sec)
                t.parents.append(by_sec[ps])
                by_sec[ps].children.append(t)
        for sec, t in by_sec.items():  # role (既定: 親があって子のないファイル・ビーコンは data)
            r = targets_role.get(sec, "")
            if r and r not in ("node", "data"):
                raise ValueError("[%s] role must be 'node' or 'data'" % sec)
            t.role = r or ("data" if (t.kind != "ping" and t.parents and not t.children) else "node")
        for sec, t in by_sec.items():  # 循環チェック
            seen, stack = set(), list(t.parents)
            while stack:
                a = stack.pop()
                if a is t:
                    raise ValueError("[%s] parent: circular dependency" % sec)
                if id(a) not in seen:
                    seen.add(id(a))
                    stack.extend(a.parents)
        if self.mail_enabled and not (self.mail_to or self.mail_always_to):
            log.warning("[mail] to / always_to are empty, so informational notices "
                        "(start/stop etc.) will not be mailed")

    @staticmethod
    def is_slack(dest):
        return dest.startswith("slack:")

    def dest_active(self, dest):
        if self.is_slack(dest):
            return self.slack[dest[6:]]["enabled"]
        return self.mail_enabled

    def resolve_addrs(self, items, where, _depth=0):
        """アドレス・slack:名前・グループ名の混在リストを宛先のリストに展開 (重複除去、順序維持)"""
        out = []
        for it in items:
            if self.is_slack(it):
                if it[6:] not in self.slack:
                    raise ValueError("%s: '%s' is not defined (add a [%s] section)" % (where, it, it))
                out.append(it)
            elif "@" in it:
                out.append(it)
            elif it in self.mail_groups:
                if _depth > 5:
                    raise ValueError("%s: group '%s' is nested too deeply (circular?)" % (where, it))
                out += self.resolve_addrs(self.mail_groups[it], where, _depth + 1)
            else:
                raise ValueError("%s: '%s' is neither a mail address, slack:NAME "
                                 "nor a group in [mail_groups]" % (where, it))
        return list(dict.fromkeys(out))


# --------------------------------------------------------------------------
# ping 実行 (fping 優先、無ければ ping を並列実行)
# --------------------------------------------------------------------------
FPING_LINE = re.compile(r"^(\S+)\s+is\s+(alive|unreachable)(?:.*?\(([\d.]+)\s*ms)?")


class Pinger:
    def __init__(self, cfg):
        self.cfg = cfg
        self.ping_path = shutil.which("ping")
        self.pool = None
        if cfg.fping_path and os.access(cfg.fping_path, os.X_OK):
            log.info("ping method: fping (%s)", cfg.fping_path)
        else:
            cfg.fping_path = ""
            if not self.ping_path:
                raise RuntimeError("neither fping nor ping was found")
            log.warning("fping not found, running ping in parallel instead "
                        "(recommended: dnf install epel-release && dnf install fping)")
            self.pool = ThreadPoolExecutor(max_workers=cfg.ping_workers)

    def check(self, hosts):
        """hosts -> {host: (alive:bool, rtt_ms or None)}。監視処理自体の失敗時は None"""
        hosts = list(dict.fromkeys(hosts))
        if not hosts:
            return {}
        if self.cfg.fping_path:
            return self._fping(hosts)
        return dict(zip(hosts, self.pool.map(self._ping_one, hosts)))

    def _fping(self, hosts):
        cmd = [self.cfg.fping_path, "-e",
               "-r", str(self.cfg.fping_retries),
               "-t", str(self.cfg.fping_timeout_ms)] + hosts
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as e:
            log.error("failed to run fping: %s", e)
            return None
        if p.returncode >= 3:  # 3:引数不正 4:システムコール失敗
            log.error("fping exited abnormally rc=%d: %s", p.returncode, p.stderr.strip())
            return None
        res = {h: (False, None) for h in hosts}  # 出力に出ない(名前解決不可等)は停止扱い
        for line in p.stdout.splitlines():
            m = FPING_LINE.match(line.strip())
            if m and m.group(1) in res:
                rtt = float(m.group(3)) if m.group(3) else None
                res[m.group(1)] = (m.group(2) == "alive", rtt)
        if p.stderr.strip():
            log.debug("fping stderr: %s", p.stderr.strip())
        return res

    def _ping_one(self, host):
        wait = max(1, int(round(self.cfg.fping_timeout_ms / 1000.0)))
        for _ in range(self.cfg.fping_retries + 1):
            try:
                p = subprocess.run([self.ping_path, "-n", "-c", "1", "-W", str(wait), host],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   universal_newlines=True, timeout=wait + 5)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if p.returncode == 0:
                m = re.search(r"time[=<]([\d.]+)", p.stdout)
                return (True, float(m.group(1)) if m else None)
        return (False, None)


# --------------------------------------------------------------------------
# 通知 (メール / Webhook)。短時間の複数イベントは1通にまとめる
# --------------------------------------------------------------------------
class Notifier(threading.Thread):
    def __init__(self, cfg, snapshot_fn):
        super().__init__(name="notifier", daemon=True)
        self.cfg = cfg
        self.snapshot_fn = snapshot_fn
        self.q = queue.Queue()

    def send(self, ev):
        self.q.put(ev)

    def close(self, timeout=60):
        self.q.put(None)
        self.join(timeout)

    def run(self):
        while True:
            ev = self.q.get()
            if ev is None:
                return
            batch, stop = [ev], False
            deadline = now() + self.cfg.batch_window
            while True:
                rem = deadline - now()
                if rem <= 0:
                    break
                try:
                    e = self.q.get(timeout=rem)
                except queue.Empty:
                    break
                if e is None:
                    stop = True
                    break
                batch.append(e)
            try:
                self.dispatch(batch)
            except Exception:
                log.exception("exception while processing notifications")
            if stop:
                return

    # ---- 本文生成 ----
    def recipients(self, ev):
        """イベントの宛先 = 対象の宛先 (情報通知は [mail] to) + always_to"""
        base = self.cfg.mail_to if ev["type"] == "INFO" else ev["target"]["mail_to"]
        return list(dict.fromkeys(list(base) + self.cfg.mail_always_to))

    def build(self, batch, cur=None):
        p = self.cfg.subject_prefix
        downs = [e for e in batch if e["type"] == "DOWN" and not e.get("fault")]
        faults = [e for e in batch if e["type"] == "DOWN" and e.get("fault")]
        ups = [e for e in batch if e["type"] == "UP"]
        reminds = [e for e in batch if e["type"] == "REMIND"]
        infos = [e for e in batch if e["type"] == "INFO"]

        if len(batch) == 1:
            e = batch[0]
            word = {"DOWN": "[DOWN]", "UP": "[RECOVERED]", "REMIND": "[STILL DOWN]", "INFO": "[INFO]"}[e["type"]]
            if e.get("fault"):
                word = {"DOWN": "[FAULT]", "REMIND": "[STILL FAULT]"}.get(e["type"], word)
            if e["type"] == "INFO":
                subject = "%s %s %s" % (p, word, e["title"])
            else:
                subject = "%s %s %s (%s)" % (p, word, e["target"]["label"], e["target"]["kind"])
        else:
            parts = []
            if downs:
                parts.append("%d down" % len(downs))
            if faults:
                parts.append("%d fault" % len(faults))
            if reminds:
                parts.append("%d still down" % len(reminds))
            if ups:
                parts.append("%d recovered" % len(ups))
            if infos:
                parts.append("%d info" % len(infos))
            subject = "%s %s" % (p, " / ".join(parts))

        lines = []
        for title, evs in (("* Down detected", downs),
                           ("* Fault detected (its parent is alive)", faults),
                           ("* Still down", reminds),
                           ("* Recovered", ups), ("* Information", infos)):
            if not evs:
                continue
            lines.append(title)
            for e in evs:
                lines.append("  " + self._event_line(e))
            lines.append("")

        if cur is None:
            cur = self.snapshot_fn()
        down_now = [t for t in cur if t["state"] == DOWN]
        unreach = [t for t in cur if t["state"] == UNREACH]
        lines.append("* Currently down: %d / %d targets" % (len(down_now), len(cur)))
        for t in down_now:
            lines.append("  - %s (%s)%s since %s, for %s" % (
                t["label"], t["kind"], " FAULT" if t.get("fault") else "",
                fmt_ts(t["state_since"]), fmt_dur(now() - t["state_since"])))
        if unreach:
            lines.append("* Unreachable because a parent is down: %d" % len(unreach))
            for t in unreach:
                lines.append("  - %s (%s)" % (t["label"], t["kind"]))
        lines += ["", "--", "nodewatch %s on %s" % (VERSION, socket.getfqdn())]
        return subject, "\n".join(lines) + "\n"

    @staticmethod
    def _event_line(e):
        if e["type"] == "INFO":
            return "%s  %s" % (fmt_ts(e["ts"]), e["title"]) + (
                "\n    " + e["detail"] if e.get("detail") else "")
        t = e["target"]
        where = t.get("host") or t.get("path") or ("ID=%s" % t.get("id"))
        s = "%s  %s [%s %s]" % (fmt_ts(e["ts"]), t["label"], t["kind"], where)
        if t.get("desc"):
            s += " " + t["desc"]
        if e.get("detail"):
            s += "\n    " + e["detail"]
        if e.get("affected"):
            s += "\n    Affected (unreachable while this is down): " + ", ".join(e["affected"])
        if e.get("downtime") is not None:
            s += "\n    Downtime: %s (since last sign of life at %s)" % (
                fmt_dur(e["downtime"]), fmt_ts(e.get("down_from")))
        return s

    # ---- 送信 ----
    def dispatch(self, batch):
        c = self.cfg
        snap = self.snapshot_fn()
        always = set(c.mail_always_to)
        # 宛先ごとに「自分宛てのイベント」と「自分が担当する対象」を求める。
        # メールは内容が同じになる宛先をまとめて1通、Slack はチャンネルごとに1投稿
        mail_groups, slack_jobs = {}, []
        for dest in dict.fromkeys(d for e in batch for d in self.recipients(e)):
            if not c.dest_active(dest):
                continue
            evs = [e for e in batch if dest in self.recipients(e)]
            if c.is_slack(dest):
                evs = [e for e in evs if e["type"] in c.slack[dest[6:]]["events"]]
                if not evs:
                    continue
            mine = snap if dest in always else [t for t in snap if dest in t["mail_to"]]
            if c.is_slack(dest):
                slack_jobs.append((dest, evs, mine))
                continue
            key = (tuple(id(e) for e in evs), tuple((t["kind"], t["name"]) for t in mine))
            mail_groups.setdefault(key, (evs, mine, []))[2].append(dest)
        # メールを先に送る (Slack 側の障害で再送待ちになってもメールが遅れないように)
        for evs, mine, addrs in mail_groups.values():
            subject, body = self.build(evs, mine)
            log.info("mail notification: %s -> %s", subject, ", ".join(addrs))
            self._retry(lambda: self.send_mail(subject, body, addrs), "mail")
        for dest, evs, mine in slack_jobs:
            subject, body = self.build(evs, mine)
            log.info("slack notification: %s -> %s", subject, dest)
            self._retry(lambda: self.send_slack(c.slack[dest[6:]]["url"], subject, body, evs),
                        "slack (%s)" % dest)
        if self.cfg.webhook_enabled and self.cfg.webhook_url:
            subject, body = self.build(batch)
            log.info("webhook notification: %s", subject)
            self._retry(lambda: self.send_webhook(subject, body), "webhook")

    def _retry(self, fn, what):
        for i, wait in enumerate((0, 10, 30, 90)):
            if wait:
                time.sleep(wait)
            try:
                fn()
                return True
            except Exception as e:
                log.error("failed to send %s (attempt %d): %s", what, i + 1, e)
        log.error("giving up sending %s", what)
        return False

    def send_mail(self, subject, body, to_addrs):
        c = self.cfg
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = c.mail_from
        msg["To"] = ", ".join(to_addrs)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain=c.mail_from.split("@")[-1])
        msg.set_content(body, charset="utf-8")
        ctx = ssl.create_default_context()
        if c.smtp_ssl:
            s = smtplib.SMTP_SSL(c.smtp_host, c.smtp_port, timeout=30, context=ctx)
        else:
            s = smtplib.SMTP(c.smtp_host, c.smtp_port, timeout=30)
        with s:
            if c.smtp_starttls and not c.smtp_ssl:
                s.starttls(context=ctx)
            if c.smtp_user:
                s.login(c.smtp_user, c.smtp_pass)
            s.send_message(msg)

    SLACK_ICON = (("DOWN", ":red_circle:"), ("FAULT", ":warning:"), ("REMIND", ":large_orange_circle:"),
                  ("UP", ":large_green_circle:"), ("INFO", ":information_source:"))

    def send_slack(self, url, subject, body, evs=()):
        types = {"FAULT" if (e["type"] == "DOWN" and e.get("fault")) else e["type"] for e in evs}
        icon = next((i for t, i in self.SLACK_ICON if t in types), ":information_source:")
        if len(body) > 35000:  # Slack の text 上限 (約 40,000 文字) 対策
            body = body[:35000] + "\n... (truncated)"
        text = "%s *%s*\n```%s```" % (icon, subject, body.rstrip("\n"))
        self._post_json(url, {"text": text})

    @staticmethod
    def _post_json(url, payload):
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()

    def send_webhook(self, subject, body):
        data = json.dumps({"text": "*%s*\n%s" % (subject, body)}).encode("utf-8")
        req = urllib.request.Request(self.cfg.webhook_url, data=data,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()


# --------------------------------------------------------------------------
# 監視本体
# --------------------------------------------------------------------------
class Monitor:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.start_time = now()
        self.pings = cfg.ping_targets
        self.beacons = cfg.beacon_targets
        self.files = cfg.file_targets
        self.by_id = {t.bid: t for t in self.beacons}
        self.by_src = {}
        for t in self.beacons:
            for s in t.sources:
                self.by_src.setdefault(s, t)
        self.unknown_warned = {}
        self.notifier = Notifier(cfg, self.snapshot)
        self.pinger = Pinger(cfg) if self.pings else None

    # ---- 状態遷移 (lock 保持中に呼ぶ) ----
    def _event(self, typ, t, detail="", downtime=None):
        td = t.to_dict()
        td["label"] = t.label
        return {"type": typ, "ts": now(), "target": td, "detail": detail,
                "downtime": downtime, "down_from": t.down_from,
                "fault": t.role == "data" and bool(t.parents) and typ in ("DOWN", "REMIND")}

    def _descendants(self, t):
        out, stack, seen = [], list(t.children), set()
        while stack:
            c = stack.pop(0)
            if id(c) in seen:
                continue
            seen.add(id(c))
            out.append(c)
            stack.extend(c.children)
        return out

    def _blocking_parent(self, t, mono=None):
        """親のうち、止まっている (または復旧直後で子をまだ判定できない) ものを返す"""
        mono = time.monotonic() if mono is None else mono
        for p in t.parents:
            if p.state != UP or p.up_mono is None or mono - p.up_mono < t.window(self.cfg):
                return p
        return None

    def _set_unreach(self, t, parent):
        if t.state == UNREACH:
            return
        if t.state == DOWN and t.notified:
            return  # 先に FAULT として通知済みなら、そのまま停止扱いを続ける
        t.down_from = t.down_from or t.last_alive or getattr(t, "mtime", None) or t.created
        t.state, t.state_since = UNREACH, t.down_from
        t.detail = "unreachable: parent %s is %s" % (parent.label, parent.state)
        t.pending_event = t.pending_until = None
        t.notified = False
        log.info("UNREACH %s (%s): parent %s is %s, not notified",
                 t.label, t.kind, parent.label, parent.state)

    def _log_event(self, t, event, **kw):
        """イベントログに 1 行 (JSON) 追記する。失敗しても監視は止めない"""
        path = self.cfg.event_log
        if not path:
            return
        ts = kw.pop("ts", None) or now()
        rec = {"ts": round(ts, 1), "time": fmt_ts(ts), "event": event,
               "target": "%s:%s" % (t.kind, t.name), "label": t.label, "kind": t.kind,
               "site": t.site, "window": t.window(self.cfg)}
        rec.update(kw)
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError as e:
            if not getattr(self, "_event_log_warned", False):
                self._event_log_warned = True
                log.warning("cannot write event log %s: %s (add StateDirectory=nodewatch to the "
                            "systemd unit, or set event_log to a writable path)", path, e)

    def _alive(self, t, wall=None, mono=None):
        """生存の証拠 (ping 応答・ビーコン受信・ファイル更新) を記録する。
        直前までの空白を max_gap に反映する (通知済みの本当の停止と、親の停止による空白は除く)。
        空白が判定時間の gap_log_ratio を超えていれば、その結果と一緒にイベントログへ記録する"""
        mono = time.monotonic() if mono is None else mono
        wall = now() if wall is None else wall
        if t.last_alive_mono is not None:
            gap = mono - t.last_alive_mono
            if not (t.state == DOWN and t.notified) and t.state != UNREACH:
                t.max_gap = max(t.max_gap, gap)
            if gap >= self.cfg.gap_log_ratio * t.window(self.cfg):
                if t.state == UNREACH:
                    outcome = "unreach"
                elif t.state == DOWN:
                    outcome = "notified" if t.notified else "suppressed"
                else:
                    outcome = "ok"
                self._log_event(t, "GAP", ts=wall, since=round(wall - gap, 1), gap=round(gap, 1),
                                outcome=outcome, fault=bool(t.fault))
        t.last_alive_mono = mono
        t.last_alive = wall

    def _set_down(self, t, detail):
        if t.state == DOWN:
            return
        if t.parents:
            bp = self._blocking_parent(t)
            if bp is not None:
                self._set_unreach(t, bp)
                return
            if t.state == UNREACH:
                detail += " (was unreachable, parent is now alive)"
            detail += " -- parent %s is alive" % ", ".join(p.label for p in t.parents)
        t.down_from = t.down_from if t.state == UNREACH and t.down_from else \
            (t.last_alive or getattr(t, "mtime", None) or t.created)
        t.state, t.state_since, t.down_since = DOWN, t.down_from, now()
        t.detail = detail
        ev = self._event("DOWN", t, detail)
        if t.notify_delay > 0:
            t.pending_event = ev
            t.pending_until = time.monotonic() + t.notify_delay
            t.notified = False
            log.warning("DOWN %s (%s): %s (will notify if not recovered within %s)",
                        t.label, t.kind, detail, fmt_dur(t.notify_delay))
        else:
            log.warning("DOWN %s (%s): %s", t.label, t.kind, detail)
            self._notify_down(t, ev)

    def _notify_down(self, t, ev):
        t.pending_event = t.pending_until = None
        t.notified = True
        t.fault = bool(ev.get("fault"))
        t.last_notified = now()
        desc = self._descendants(t)
        if desc:
            ev["affected"] = [c.label for c in desc]
        self._log_event(t, "DOWN", since=t.down_from, fault=t.fault)
        self.notifier.send(ev)

    def _check_pending(self, mono):
        """猶予が切れても停止したままの対象の DOWN を通知する"""
        for t in self.pings + self.beacons + self.files:
            if t.pending_event is not None and t.state == DOWN and mono >= t.pending_until:
                bp = self._blocking_parent(t, mono) if t.parents else None
                if bp is not None:  # 猶予中に親が止まった: 子は到達不能として扱う
                    self._set_unreach(t, bp)
                    continue
                log.warning("DOWN confirmed %s (%s): still down after %s, notifying",
                            t.label, t.kind, fmt_dur(t.notify_delay))
                self._notify_down(t, t.pending_event)

    def _set_up(self, t, detail=""):
        t.last_ok = now()
        if t.state == UP:
            return
        prev = t.state
        t.state, t.state_since, t.detail = UP, now(), detail
        t.up_mono = time.monotonic()
        if prev == UNREACH:
            log.info("UP %s (%s): was unreachable while its parent was down", t.label, t.kind)
        elif prev == DOWN:
            dt = now() - t.down_from
            if t.notified:
                log.warning("RECOVERED %s (%s) downtime %s", t.label, t.kind, fmt_dur(dt))
                if self.cfg.notify_recovery:
                    self.notifier.send(self._event("UP", t, detail, downtime=dt))
            else:
                t.suppressed += 1
                log.warning("SUPPRESSED %s (%s): recovered within notify_delay, no notification "
                            "(silent for %s since %s; suppressed %d times so far)",
                            t.label, t.kind, fmt_dur(dt), fmt_ts(t.down_from), t.suppressed)
        else:
            log.info("UP %s (%s)", t.label, t.kind)
        t.pending_event = t.pending_until = None
        t.notified = t.fault = False
        t.down_since = t.down_from = None

    def snapshot(self):
        with self.lock:
            out = []
            for t in self.pings + self.beacons + self.files:
                d = t.to_dict()
                d["label"] = t.label
                out.append(d)
            return out

    # ---- ping ループ ----
    def ping_loop(self):
        log.info("ping monitoring started: %d targets / every %d sec", len(self.pings), self.cfg.check_interval)
        while not self.stop.is_set():
            t0 = now()
            res = self.pinger.check([t.host for t in self.pings])
            if res is not None:
                with self.lock:
                    for t in self.pings:
                        alive, rtt = res.get(t.host, (False, None))
                        if alive:
                            t.fails, t.rtt = 0, rtt
                            self._alive(t)
                            self._set_up(t, "ping reply received")
                        else:
                            t.fails += 1
                            t.rtt = None
                            log.debug("no reply %s (%d/%d)", t.label, t.fails, t.threshold)
                            if t.fails >= t.threshold:
                                self._set_down(t, "no ping reply %d times in a row (interval %s)"
                                               % (t.fails, fmt_dur(self.cfg.check_interval)))
            self.stop.wait(max(0.5, self.cfg.check_interval - (now() - t0)))

    # ---- ビーコン受信 ----
    def beacon_loop(self):
        c = self.cfg
        fam = socket.AF_INET6 if ":" in c.beacon_listen else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind((c.beacon_listen, c.beacon_port))
        sock.settimeout(1.0)
        log.info("beacon listener started: udp %s:%d / %d targets", c.beacon_listen, c.beacon_port, len(self.beacons))
        while not self.stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError as e:
                log.error("receive error: %s", e)
                time.sleep(1)
                continue
            try:
                self.handle_beacon(data, normalize_ip(addr[0]))
            except Exception:
                log.exception("exception while handling beacon (from %s)", addr[0])
        sock.close()

    def parse_beacon(self, data):
        """戻り値: (id or None, 署名検証OKか)"""
        text = data.decode("utf-8", "replace").strip()
        bid, obj = None, None
        if text.startswith("{"):
            try:
                obj = json.loads(text)
                bid = str(obj.get("id")) if obj.get("id") is not None else None
            except ValueError:
                pass
        else:
            m = re.match(r"^(?:ALIVE|HB|BEACON|HEARTBEAT)[\s:]+(\S+)", text, re.I)
            if m:
                bid = m.group(1)
        if not self.cfg.beacon_key:
            return bid, True
        # 共有鍵あり: {"id":..,"ts":..,"sig": hex(HMAC-SHA256(key, "id|ts"))} 必須
        if not obj or bid is None:
            return bid, False
        try:
            ts = int(obj.get("ts"))
        except (TypeError, ValueError):
            return bid, False
        if abs(now() - ts) > self.cfg.beacon_max_skew:
            return bid, False
        exp = hmac.new(self.cfg.beacon_key, ("%s|%d" % (bid, ts)).encode(), hashlib.sha256).hexdigest()
        return bid, hmac.compare_digest(exp, str(obj.get("sig", "")))

    def handle_beacon(self, data, src):
        bid, ok = self.parse_beacon(data)
        if bid:
            t = self.by_id.get(bid)  # ID 付きは ID で厳密に照合
        else:
            t = None if self.cfg.beacon_key else self.by_src.get(src)  # ID 無しは送信元IPで照合
        if t is None or not ok:
            self._warn_unknown(src, bid, "invalid signature" if (t and not ok) else "not registered")
            return
        if t.sources and src not in t.sources:
            self._warn_unknown(src, bid, "source IP mismatch")
            return
        with self.lock:
            t.last_seen_mono = time.monotonic()
            t.last_src = src
            t.count += 1
            self._alive(t, mono=t.last_seen_mono)
            self._set_up(t, "beacon received (from %s)" % src)

    def _warn_unknown(self, src, bid, why):
        key = (src, bid, why)
        if now() - self.unknown_warned.get(key, 0) > 600:
            self.unknown_warned[key] = now()
            log.warning("beacon discarded (%s): from=%s id=%s", why, src, bid)

    # ---- ファイル更新監視 ----
    def check_files(self, start_mono):
        """mtime/inode/size の変化を「更新」とみなす。判定は monotonic 時計で行うので
        監視サーバの時刻補正 (NTP) で誤報が出ない"""
        probes = [(t, t.probe()) for t in self.files]  # stat はロック外で
        mono = time.monotonic()
        with self.lock:
            for t, pr in probes:
                if pr is not None:
                    sig, mtime, matched = pr
                    if t.sig is None:
                        # 初回: 最終更新が timeout 以内なら生きているとみなす
                        age = max(0.0, now() - mtime)
                        if age <= t.timeout:
                            t.last_change_mono = mono - age
                            t.last_alive, t.last_alive_mono = now() - age, mono - age
                    elif sig != t.sig:
                        t.last_change_mono = mono
                        self._alive(t, mono=mono)
                    t.sig, t.mtime, t.matched = sig, mtime, matched
                last = t.last_change_mono
                if last is not None and mono - last <= t.timeout:
                    self._set_up(t, "file is being updated (%s)" % (t.matched or t.path))
                elif last is None:
                    if mono - start_mono > self.cfg.startup_grace + t.timeout:
                        why = ("file does not exist" if pr is None
                               else "file not updated since startup (last update %s)" % fmt_ts(t.mtime))
                        self._set_down(t, "%s: %s" % (why, t.path))
                else:
                    if pr is None:
                        why = "file disappeared"
                    else:
                        why = "file updates stopped (last update %s)" % fmt_ts(t.mtime)
                    self._set_down(t, "%s, no update for more than %s: %s" % (why, fmt_dur(t.timeout), t.path))

    # ---- 定期処理: ビーコン途絶判定・ファイル監視・再通知・状態ファイル ----
    def housekeeping_loop(self):
        start_mono = time.monotonic()
        last_status = 0.0
        while not self.stop.wait(0.5):
            if self.files:
                self.check_files(start_mono)
            mono = time.monotonic()
            with self.lock:
                for t in self.beacons:
                    last = t.last_seen_mono
                    if last is None:
                        # 起動後一度も受信していない: 猶予 + timeout 経過で停止扱い
                        if mono - start_mono > self.cfg.startup_grace + t.timeout:
                            self._set_down(t, "no beacon received since startup")
                    elif mono - last > t.timeout:
                        self._set_down(t, "beacon lost (last received %s, nothing for more than %s)"
                                       % (fmt_ts(t.last_alive), fmt_dur(t.timeout)))
                self._check_pending(mono)
                ri = self.cfg.reminder_interval
                if ri > 0:
                    for t in self.pings + self.beacons + self.files:
                        if t.state == DOWN and t.notified and now() - t.last_notified >= ri:
                            t.last_notified = now()
                            ev = self._event("REMIND", t, "down since %s (%s)" % (
                                fmt_ts(t.down_from), fmt_dur(now() - t.down_from)))
                            ev["fault"] = t.fault
                            self.notifier.send(ev)
            if now() - last_status >= 5:
                last_status = now()
                self.write_status()

    def write_status(self):
        path = self.cfg.status_file
        if not path:
            return
        try:
            d = os.path.dirname(path)
            if d:
                os.makedirs(d, exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"updated": now(), "started": self.start_time,
                           "targets": self.snapshot()}, f, ensure_ascii=False, indent=1)
            os.replace(tmp, path)
        except OSError as e:
            log.debug("failed to write status file: %s", e)

    # ---- 起動/停止 ----
    def run(self):
        self.notifier.start()
        threads = []
        if self.pings:
            threads.append(threading.Thread(target=self.ping_loop, name="ping", daemon=True))
        if self.beacons and self.cfg.beacon_enabled:
            threads.append(threading.Thread(target=self.beacon_loop, name="beacon", daemon=True))
        elif self.beacons:
            log.warning("[beacon] enabled=no, so %d beacon targets will not be monitored", len(self.beacons))
            self.beacons = []
        threads.append(threading.Thread(target=self.housekeeping_loop, name="housekeeping", daemon=True))
        for th in threads:
            th.start()
        if self.cfg.notify_lifecycle:
            self.notifier.send({"type": "INFO", "ts": now(), "title": "Monitoring started",
                                "detail": "targets: ping %d / beacon %d / file %d" % (
                                    len(self.pings), len(self.beacons), len(self.files))})

        def on_signal(signum, _frame):
            log.info("received signal %d, shutting down", signum)
            self.stop.set()
        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGINT, on_signal)

        while not self.stop.wait(1):
            dead = [th.name for th in threads if not th.is_alive()]
            if dead:
                log.critical("monitoring thread died: %s", dead)
                self.notifier.send({"type": "INFO", "ts": now(),
                                    "title": "Monitoring thread stopped unexpectedly", "detail": ", ".join(dead)})
                self.stop.set()
                self.notifier.close()
                sys.exit(1)  # systemd に再起動させる
        if self.cfg.notify_lifecycle:
            self.notifier.send({"type": "INFO", "ts": now(), "title": "Monitoring stopped"})
        self.notifier.close()
        self.write_status()


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# レポート (--report): イベントログ / journal から途絶と通知を集計する
# --------------------------------------------------------------------------
def parse_dur(text):
    """fmt_dur の逆変換 ("1h 2m 3s" -> 3723)"""
    total = 0
    for n, u in re.findall(r"(\d+)\s*(d|h|m|s)", text):
        total += int(n) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[u]
    return total


def load_events_file(path, since_ts):
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("ts", 0) >= since_ts:
                    out.append(r)
    except OSError as e:
        print("cannot read event log %s: %s" % (path, e))
        return None
    return out


J_SUPP = re.compile(r"SUPPRESSED (.+?) \((ping|file|beacon)\): .*?silent for ([^;]+?) since ")
J_RECV = re.compile(r"RECOVERED (.+?) \((ping|file|beacon)\) downtime (.+?)\s*$")
J_DOWN = re.compile(r"DOWN confirmed (.+?) \((ping|file|beacon)\)")
# 停止を判定した行。"(will notify if ...)" が無ければ即時通知 (v1.4.0 より前、または notify_delay = 0)
J_DOWN_DETECT = re.compile(r"(?:housekeeping|ping): DOWN (?!confirmed )(.+?) \((ping|file|beacon)\): (.*)$")
J_LAST = re.compile(r"\(last (?:update|received) (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")


def parse_ts(text):
    try:
        return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return None


def load_events_journal(days):
    """v1.4.0 以降が journal に残したログ (SUPPRESSED / RECOVERED / DOWN confirmed) を読む。
    「問題なし」の途絶は journal に無いので、見送り (suppressed) と通知 (notified) だけになる"""
    cmd = ["journalctl", "-u", "nodewatch", "-o", "short-unix", "--no-pager",
           "--since", "%d days ago" % days]
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        print("cannot run journalctl: %s" % e)
        return None
    if p.returncode != 0 and not p.stdout:
        print("journalctl failed: %s (run as root?)" % p.stderr.strip())
        return None
    return parse_journal_lines(p.stdout.splitlines())


def parse_journal_lines(lines):
    """journalctl -o short-unix の行からイベントを作る。
    復旧の行は、直前の停止判定の行にある「最終更新 / 最終受信」時刻から実際の空白を求める
    (v1.4.0 より前の downtime は判定時刻から数えていて短いため)"""
    out = []
    down_start = {}  # label -> 途絶の始まり (停止判定の行の last update / last received)
    for line in lines:
        head, _, msg = line.partition(" ")
        try:
            ts = float(head)
        except ValueError:
            continue
        m = J_DOWN_DETECT.search(msg)
        if m:
            label, kind, detail = m.group(1), m.group(2), m.group(3)
            lm = J_LAST.search(detail)
            down_start[label] = parse_ts(lm.group(1)) if lm else None
            if "will notify if not recovered within" not in detail:  # 即時通知
                out.append({"ts": ts, "time": fmt_ts(ts), "event": "DOWN", "label": label,
                            "kind": kind, "since": down_start[label] or ts})
            continue
        m = J_SUPP.search(msg)
        if m:
            gap = parse_dur(m.group(3))
            out.append({"ts": ts, "time": fmt_ts(ts), "event": "GAP", "label": m.group(1),
                        "kind": m.group(2), "gap": gap, "since": ts - gap, "outcome": "suppressed"})
            down_start.pop(m.group(1), None)
            continue
        m = J_RECV.search(msg)
        if m:
            label = m.group(1)
            st = down_start.pop(label, None)
            gap = (ts - st) if st else parse_dur(m.group(3))
            out.append({"ts": ts, "time": fmt_ts(ts), "event": "GAP", "label": label,
                        "kind": m.group(2), "gap": round(gap, 1), "since": ts - gap,
                        "outcome": "notified"})
            continue
        m = J_DOWN.search(msg)
        if m:
            out.append({"ts": ts, "time": fmt_ts(ts), "event": "DOWN", "label": m.group(1),
                        "kind": m.group(2), "since": down_start.get(m.group(1)) or ts})
    return out


def nice_ceil(sec):
    step = 30 if sec < 300 else 60 if sec < 1800 else 300
    return int(-(-sec // step) * step)


def analyze(events, cfg):
    gaps = [e for e in events if e.get("event") == "GAP"]
    windows = {t.label: t.window(cfg)
               for t in cfg.ping_targets + cfg.beacon_targets + cfg.file_targets}
    per = defaultdict(lambda: {"ok": 0, "suppressed": 0, "notified": 0, "unreach": 0,
                               "max_ok": 0.0, "max_notified": 0.0, "kind": "", "hours": [0] * 24})
    hours = [[0, 0, 0] for _ in range(24)]  # ok, suppressed, notified
    daily = defaultdict(lambda: [0, 0, 0])
    for e in gaps:
        d = per[e["label"]]
        d["kind"] = e.get("kind", "")
        o = e.get("outcome", "ok")
        d[o] = d.get(o, 0) + 1
        if o in ("ok", "suppressed"):
            d["max_ok"] = max(d["max_ok"], e.get("gap", 0))
        elif o == "notified":
            d["max_notified"] = max(d["max_notified"], e.get("gap", 0))
        if o == "unreach":
            continue
        lt = time.localtime(e.get("since", e["ts"]))
        d["hours"][lt.tm_hour] += 1
        idx = {"ok": 0, "suppressed": 1, "notified": 2}[o]
        hours[lt.tm_hour][idx] += 1
        daily[time.strftime("%Y-%m-%d", lt)][idx] += 1
    rows = []
    for label, d in per.items():
        win = windows.get(label)
        sug = None
        if win and d["max_ok"] * 1.5 > win:
            sug = nice_ceil(d["max_ok"] * 1.5)
        rows.append(dict(d, label=label, window=win, suggest=sug))
    rows.sort(key=lambda r: (-r["notified"], -r["suppressed"], -r["ok"], r["label"]))
    # 同時多発: 途絶の始まりが 60 秒以内にそろった 3 対象以上のまとまり
    cand = sorted((e for e in gaps if e.get("outcome") != "unreach"), key=lambda e: e.get("since", e["ts"]))
    clusters, cur = [], []
    for e in cand:
        st = e.get("since", e["ts"])
        if cur and st - cur[0].get("since", cur[0]["ts"]) > 60:
            clusters.append(cur)
            cur = []
        cur.append(e)
    if cur:
        clusters.append(cur)
    clusters = [c for c in clusters if len({e["label"] for e in c}) >= 3]
    return rows, hours, daily, clusters


def run_report(cfg, a):
    since_ts = now() - a.days * 86400
    if a.journal:
        events = load_events_journal(a.days)
        source = "journal (suppressed / notified only)"
    else:
        events = load_events_file(cfg.event_log, since_ts)
        source = cfg.event_log
    if events is None:
        return 1
    if a.target:
        events = [e for e in events if a.target in e.get("label", "") or a.target in e.get("target", "")]
    rows, hours, daily, clusters = analyze(events, cfg)
    n_down = sum(1 for e in events if e.get("event") == "DOWN")

    w = max([text_width(r["label"]) for r in rows] + [6])
    print("nodewatch report: last %d days (%s - %s)  source: %s" % (
        a.days, fmt_ts(since_ts), fmt_ts(now()), source))
    print("gaps = silences longer than %d%% of the target's timeout; DOWN notifications: %d"
          % (cfg.gap_log_ratio * 100, n_down))
    print()
    print("* Per target (sorted by notified / suppressed)")
    print("  %s %4s %5s %5s %5s %8s %9s %8s %8s" % (
        pad("TARGET", w), "OK", "SUPPR", "NOTIF", "UNRCH", "MAXGAP", "MAXNOTIF", "TIMEOUT", "SUGGEST"))
    for r in rows:
        print("  %s %4s %5s %5s %5s %8s %9s %8s %8s" % (
            pad(r["label"], w), r["ok"] or "-", r["suppressed"] or "-", r["notified"] or "-",
            r["unreach"] or "-", ("%ds" % r["max_ok"]) if r["max_ok"] else "-",
            ("%ds" % r["max_notified"]) if r["max_notified"] else "-",
            ("%ds" % r["window"]) if r["window"] else "?",
            ("%ds" % r["suggest"]) if r["suggest"] else "-"))
    print("  MAXGAP = longest gap that did not end in a notification; SUGGEST = 1.5x MAXGAP when it")
    print("  exceeds the current timeout. NOTIF can still be false alarms (e.g. data sent only on change).")
    print()
    print("* By hour of day (start of the gap, all targets)   # = ok, s = suppressed, N = notified")
    peak = max([sum(h) for h in hours] + [1])
    for hr, (o, su, no) in enumerate(hours):
        scale = 50.0 / peak
        bar = "#" * int(round(o * scale)) + "s" * int(round(su * scale)) + "N" * int(round(no * scale))
        print("  %02d:00 %5d  %s" % (hr, o + su + no, bar))
    print()
    print("* By day   OK / SUPPR / NOTIF")
    for d in sorted(daily):
        print("  %s  %5d %5d %5d" % (d, *daily[d]))
    print()
    print("* Simultaneous gaps (3+ targets within 60 s) -- suspect network / switch / receiver")
    if not clusters:
        print("  none")
    for c in clusters:
        labels = sorted({e["label"] for e in c})
        st = min(e.get("since", e["ts"]) for e in c)
        print("  %s  %d targets, longest %s: %s" % (
            fmt_ts(st), len(labels), fmt_dur(max(e.get("gap", 0) for e in c)),
            ", ".join(labels[:6]) + (" ..." if len(labels) > 6 else "")))

    if a.csv:
        with open(a.csv, "w", encoding="utf-8-sig") as f:  # BOM 付き: Excel で文字化けしない
            f.write("time,event,outcome,label,kind,gap_start,gap_sec,fault\n")
            for e in sorted(events, key=lambda e: e["ts"]):
                f.write('%s,%s,%s,"%s",%s,%s,%s,%s\n' % (
                    e.get("time") or fmt_ts(e["ts"]), e.get("event"), e.get("outcome", ""),
                    e.get("label", "").replace('"', '""'), e.get("kind", ""),
                    fmt_ts(e["since"]) if e.get("since") else "", e.get("gap", ""), e.get("fault", "")))
        print("\nCSV written: %s" % a.csv)
    if a.html:
        write_html_report(a.html, rows, hours, daily, clusters, a, since_ts, source, n_down, cfg)
        print("HTML written: %s" % a.html)
    return 0


def write_html_report(path, rows, hours, daily, clusters, a, since_ts, source, n_down, cfg):
    esc = html.escape
    peak = max([max(r["hours"]) for r in rows] + [1])

    def cell(n):
        if not n:
            return '<td class="z"></td>'
        alpha = 0.15 + 0.85 * n / peak
        return '<td style="background:rgba(214,69,65,%.2f)" title="%d">%d</td>' % (alpha, n, n)

    hdr = "".join("<th>%02d</th>" % h for h in range(24))
    heat = "".join("<tr><th class=l>%s</th>%s<td class=n>%d</td><td class=n>%d</td></tr>" % (
        esc(r["label"]), "".join(cell(n) for n in r["hours"]), r["suppressed"], r["notified"])
        for r in rows)
    tot = [sum(h) for h in hours]
    heat += "<tr class=t><th class=l>合計</th>%s<td></td><td></td></tr>" % "".join(
        "<td>%s</td>" % (n or "") for n in tot)
    summary = "".join(
        "<tr><td class=l>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
        "<td>%s</td><td>%s</td><td><b>%s</b></td></tr>" % (
            esc(r["label"]), r["kind"], r["ok"] or "", r["suppressed"] or "", r["notified"] or "",
            r["unreach"] or "", ("%ds" % r["max_ok"]) if r["max_ok"] else "",
            ("%ds" % r["max_notified"]) if r["max_notified"] else "",
            ("%ds" % r["window"]) if r["window"] else "?", ("%ds" % r["suggest"]) if r["suggest"] else "")
        for r in rows)
    days = "".join("<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td></tr>" % (d, *daily[d])
                   for d in sorted(daily))
    cl = "".join("<tr><td>%s</td><td>%d</td><td>%s</td><td class=l>%s</td></tr>" % (
        fmt_ts(min(e.get("since", e["ts"]) for e in c)), len({e["label"] for e in c}),
        fmt_dur(max(e.get("gap", 0) for e in c)), esc(", ".join(sorted({e["label"] for e in c}))))
        for c in clusters) or "<tr><td colspan=4>なし</td></tr>"
    doc = """<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<title>nodewatch レポート</title><style>
body{font-family:system-ui,"Hiragino Sans","Noto Sans JP",sans-serif;margin:24px;color:#222}
h1{font-size:20px}h2{font-size:16px;margin-top:28px}p.m{color:#666;font-size:13px}
table{border-collapse:collapse;font-size:12px}td,th{border:1px solid #ddd;padding:3px 6px;text-align:right}
th{background:#f4f4f4;white-space:nowrap}.l{text-align:left;white-space:nowrap}td.z{background:#fafafa}
table.h td{width:22px;text-align:center}tr.t td,tr.t th{font-weight:bold;background:#f4f4f4}
td.n{background:#fff;color:#555}
</style></head><body>
<h1>nodewatch 途絶・障害レポート</h1>
<p class=m>期間: %s 〜 %s (%d 日) / データ: %s / 通知した停止 (DOWN): %d 件 /
途絶 = 判定時間の %d%% を超えた空白</p>
<h2>時間帯別の途絶 (対象 × 時刻、途絶が始まった時刻で集計)</h2>
<table class=h><tr><th class=l>対象</th>%s<th>見送り</th><th>通知</th></tr>%s</table>
<h2>対象別の集計</h2>
<p class=m>最大空白 = 通知に至らなかった途絶の最長。推奨 = 最大空白の 1.5 倍 (今の値を超える場合のみ)。
通知の中にも誤報 (値が変わった時だけ送るデータ等) が含まれることがあります。</p>
<table><tr><th class=l>対象</th><th>種類</th><th>問題なし</th><th>見送り</th><th>通知</th>
<th>到達不能</th><th>最大空白</th><th>最長(通知)</th><th>今の timeout</th><th>推奨</th></tr>%s</table>
<h2>同時多発 (60 秒以内に 3 対象以上) — ネットワーク・スイッチ・受信側を疑う</h2>
<table><tr><th>開始</th><th>対象数</th><th>最長</th><th class=l>対象</th></tr>%s</table>
<h2>日別</h2>
<table><tr><th>日付</th><th>問題なし</th><th>見送り</th><th>通知</th></tr>%s</table>
<p class=m>nodewatch %s on %s / 作成 %s</p>
</body></html>""" % (fmt_ts(since_ts), fmt_ts(now()), a.days, esc(source), n_down,
                     cfg.gap_log_ratio * 100, hdr, heat, summary, cl, days,
                     VERSION, esc(socket.getfqdn()), fmt_ts(now()))
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


def print_status(path):
    try:
        with open(path, encoding="utf-8") as f:
            st = json.load(f)
    except OSError as e:
        print("cannot read status file: %s" % e)
        return 1
    age = now() - st["updated"]
    print("Updated: %s (%d sec ago)  Started: %s" % (fmt_ts(st["updated"]), age, fmt_ts(st["started"])))
    if age > 30:
        print("!! Status file is stale. nodewatch may not be running")
    targets = st["targets"]
    w = max([text_width(t["label"]) for t in targets] + [6])
    print("%-8s %-6s %s %-19s %7s %7s %5s  %s" % (
        "STATE", "KIND", pad("TARGET", w), "SINCE", "TIMEOUT", "MAXGAP", "SUPPR", "DETAIL"))
    order = {DOWN: 0, UNREACH: 1, UNKNOWN: 2, UP: 3}
    for t in sorted(targets, key=lambda x: (order.get(x["state"], 9), x["label"])):
        state = "FAULT" if (t["state"] == DOWN and t.get("fault")) else t["state"]
        state += "?" if t.get("pending") else ""
        to = t.get("timeout")
        print("%-8s %-6s %s %-19s %7s %7s %5s  %s" % (
            state, t["kind"], pad(t["label"], w), fmt_ts(t["state_since"]),
            ("%ds" % to) if to else "-",
            ("%.0fs" % t["max_gap"]) if t.get("max_gap") else "-",
            t.get("suppressed", 0) or "-", t.get("detail", "")))
    print()
    print("FAULT = down although its parent is alive (e.g. cnd arrives but data does not)")
    print("UNREACH = not judged because a parent is down (not notified)")
    print("DOWN? = down but within notify_delay (not notified yet)")
    print("MAXGAP = longest silence observed since start (real notified outages excluded)")
    print("SUPPR = times a short outage recovered within notify_delay and was not notified")
    return 0


def watch_file(path, seconds):
    """ファイルの stat を 0.1 秒ごとに観察し、変化と更新間隔を表示する (timeout 決めの参考)"""
    def snap():
        try:
            st = os.stat(path)
        except OSError as e:
            return None, str(e)
        return (st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_size), None

    def t(ns):
        return time.strftime("%H:%M:%S", time.localtime(ns / 1e9)) + ".%03d" % (ns // 1000000 % 1000)

    print("watching %s for %d sec (Ctrl-C to stop)" % (os.path.abspath(path), seconds))
    print("%-12s %-8s %-12s %-12s %-10s %-8s %s" % ("NOW", "GAP", "MTIME", "CTIME", "INODE", "SIZE", "CHANGED"))
    prev, err = snap()
    # 開始時点の状態を必ず表示する (読めない場合はその理由も)
    if prev is None:
        print("%-12s %-8s %s" % (time.strftime("%H:%M:%S"), "", "!! cannot stat: " + err))
    else:
        print("%-12s %-8s %-12s %-12s %-10d %-8d %s" % (
            time.strftime("%H:%M:%S"), "-", t(prev[0]), t(prev[1]), prev[2], prev[3],
            "(initial, last change %.0f sec ago)" % (time.time() - max(prev[0], prev[1]) / 1e9)))
    first_err = err
    last_change = time.monotonic()
    gaps, n_m, n_c, n_mtime_only_c = [], 0, 0, 0
    end = time.monotonic() + seconds
    try:
        while time.monotonic() < end:
            time.sleep(0.1)
            cur, err = snap()
            if cur == prev:
                continue
            mono = time.monotonic()
            if cur is None:
                print("%-12s %-8s %s" % (time.strftime("%H:%M:%S"), "", "!! " + err))
            else:
                what = []
                if prev is None:
                    what.append("appeared")
                else:
                    if cur[0] != prev[0]:
                        what.append("mtime")
                        n_m += 1
                    if cur[1] != prev[1]:
                        what.append("ctime")
                        n_c += 1
                        if cur[0] == prev[0]:
                            n_mtime_only_c += 1
                    if cur[2] != prev[2]:
                        what.append("inode")
                    if cur[3] != prev[3]:
                        what.append("size")
                gap = mono - last_change
                gaps.append(gap)
                last_change = mono
                print("%-12s %-8s %-12s %-12s %-10d %-8d %s" % (
                    time.strftime("%H:%M:%S"), "%.1fs" % gap, t(cur[0]), t(cur[1]),
                    cur[2], cur[3], ",".join(what)))
            prev = cur
    except KeyboardInterrupt:
        pass
    print()
    if prev is None and not gaps:
        print("Summary: the file could not be read during the whole period (%s)." % first_err)
        print("  Check the path and that this user can reach the directory, e.g.:")
        print("    sudo -u nodewatch stat %s" % os.path.abspath(path))
        return 1
    if len(gaps) < 2:
        print("Summary: the file changed %d time(s). It is not being updated regularly." % len(gaps))
        return 0
    g = sorted(gaps[1:])  # 最初の1回は観察開始からの経過なので除く
    print("Summary: %d changes, gap avg %.1fs / max %.1fs (95%%: %.1fs)" % (
        len(gaps), sum(g) / len(g), g[-1], g[int(len(g) * 0.95) - 1 if len(g) > 1 else 0]))
    if n_mtime_only_c:
        print("  !! %d of %d changes updated ctime only (mtime unchanged)." % (n_mtime_only_c, n_c))
        print("     Monitoring mtime alone would miss these updates (v1.3.1 and later also watch ctime).")
    print("  Suggested timeout: at least %d sec (about 2-3x the maximum gap)" % max(3, int(g[-1] * 2.5 + 0.999)))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Node monitoring by ping, beacon and file updates")
    ap.add_argument("-c", "--config", default=DEFAULT_CONF)
    ap.add_argument("--check-config", action="store_true", help="validate the configuration and list targets")
    ap.add_argument("--test-mail", "--test-notify", dest="test_mail", action="store_true",
                    help="send a test notification to every recipient (mail and Slack)")
    ap.add_argument("--status", action="store_true", help="show current monitoring status")
    ap.add_argument("--watch-file", metavar="PATH",
                    help="diagnose: observe how a file is updated (mtime/ctime/inode/size and gaps)")
    ap.add_argument("--seconds", type=int, default=60, help="duration for --watch-file (default 60)")
    ap.add_argument("--report", action="store_true",
                    help="analyze gaps and notifications (per target, by hour, simultaneous)")
    ap.add_argument("--days", type=int, default=7, help="period for --report (default 7)")
    ap.add_argument("--target", help="--report: only targets whose name contains this text")
    ap.add_argument("--journal", action="store_true",
                    help="--report: read the systemd journal instead of the event log (past data, root)")
    ap.add_argument("--csv", metavar="FILE", help="--report: also write all events as CSV (Excel)")
    ap.add_argument("--html", metavar="FILE", help="--report: also write an HTML report with a heat map")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args()

    fmt = "%(levelname)s %(threadName)s: %(message)s" if os.environ.get("JOURNAL_STREAM") \
        else "%(asctime)s %(levelname)s %(threadName)s: %(message)s"
    logging.basicConfig(level=logging.INFO, format=fmt)

    if a.watch_file:  # 設定ファイル不要の診断
        return watch_file(a.watch_file, a.seconds)

    try:
        cfg = Config(a.config)
    except (OSError, ValueError, configparser.Error) as e:
        log.error("configuration error: %s", e)
        return 2
    log.setLevel(logging.DEBUG if a.verbose else getattr(logging, cfg.log_level, logging.INFO))

    if a.status:
        return print_status(cfg.status_file)

    if a.report:
        return run_report(cfg, a)

    if a.check_config:
        all_t = cfg.ping_targets + cfg.beacon_targets + cfg.file_targets
        lw = max([text_width(t.label) for t in all_t] + [10]) + 2
        par = lambda t: ("  parent=%s role=%s" % (
            ",".join("%s:%s" % (p.kind, p.name) for p in t.parents), t.role)) if t.parents else ""
        print("Ping targets: %d" % len(cfg.ping_targets))
        for t in cfg.ping_targets:
            print("  %s host=%s fail_threshold=%d notify_delay=%ss%s" % (
                pad(t.label, lw), t.host, t.threshold, t.notify_delay, par(t)))
        print("Beacon targets: %d (udp %s:%d)" % (len(cfg.beacon_targets), cfg.beacon_listen, cfg.beacon_port))
        for t in cfg.beacon_targets:
            print("  %s id=%s source=%s timeout=%ss notify_delay=%ss%s" % (
                pad(t.label, lw), t.bid, ",".join(sorted(t.sources)) or "(any)", t.timeout,
                t.notify_delay, par(t)))
        print("File targets: %d" % len(cfg.file_targets))
        for t in cfg.file_targets:
            pr = t.probe()
            cur = ("last update %s (%d sec ago)" % (fmt_ts(pr[1]), now() - pr[1])) if pr else "!! file not found"
            print("  %s path=%s timeout=%ss notify_delay=%ss%s  %s" % (
                pad(t.label, lw), t.path, t.timeout, t.notify_delay, par(t), cur))
        print("Mail: %s" % ("enabled" if cfg.mail_enabled else "disabled"))
        print("  default recipients (to)  : %s" % (", ".join(cfg.mail_to) or "-"))
        print("  all notices (always_to)  : %s" % (", ".join(cfg.mail_always_to) or "-"))
        print("  recipients per target:")
        for t in cfg.ping_targets + cfg.beacon_targets + cfg.file_targets:
            rc = list(dict.fromkeys(t.mail_to + cfg.mail_always_to))
            print("    %s %s%s" % (pad(t.label, lw), ", ".join(rc), "" if t.mail_to_spec else "  (default)"))
        print("Slack: %d channels" % len(cfg.slack))
        for name, ch in cfg.slack.items():
            print("  slack:%-24s events=%s%s" % (name, ",".join(e for e in EVENT_TYPES if e in ch["events"]),
                                                 "" if ch["enabled"] else "  (disabled)"))
        print("Webhook: %s" % ("enabled" if cfg.webhook_enabled else "disabled"))
        return 0

    if a.test_mail:
        n = Notifier(cfg, lambda: [])
        ok = True
        # 登場する全宛先 (メール・Slack) へ、そこに届く対象の一覧を付けて1通ずつ送る
        targets = cfg.ping_targets + cfg.beacon_targets + cfg.file_targets
        dests = list(dict.fromkeys(cfg.mail_to + cfg.mail_always_to +
                                   [x for t in targets for x in t.mail_to] +
                                   ["slack:" + k for k in cfg.slack]))
        for dest in dests:
            if not cfg.dest_active(dest):
                print("skipping %s (disabled)" % dest)
                continue
            mine = targets if dest in cfg.mail_always_to else [t for t in targets if dest in t.mail_to]
            body = ("This is a test notification from nodewatch.\n\n"
                    "This destination (%s) will receive notifications for:\n" % dest)
            body += "".join("  - %s (%s)\n" % (t.label, t.kind) for t in mine) or "  (none)\n"
            if dest in cfg.mail_to or dest in cfg.mail_always_to:
                body += "  + informational notices (start/stop etc.)\n"
            if cfg.is_slack(dest):
                ch = cfg.slack[dest[6:]]
                body += "Event types: %s\n" % ", ".join(e for e in EVENT_TYPES if e in ch["events"])
            subject = cfg.subject_prefix + " Test notification"
            print("sending to %s (%d targets)" % (dest, len(mine)))
            if cfg.is_slack(dest):
                ok &= n._retry(lambda: n.send_slack(ch["url"], subject, body), "slack (%s)" % dest)
            else:
                ok &= n._retry(lambda: n.send_mail(subject, body, [dest]), "mail")
        if cfg.webhook_enabled:
            ok &= n._retry(lambda: n.send_webhook("nodewatch test notification", "This is a test."), "webhook")
        print("Sent successfully" if ok else "Failed to send (check the log)")
        return 0 if ok else 1

    if not (cfg.ping_targets or cfg.beacon_targets or cfg.file_targets):
        log.error("no monitoring targets configured")
        return 2
    try:
        Monitor(cfg).run()
    except RuntimeError as e:
        log.error("%s", e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
