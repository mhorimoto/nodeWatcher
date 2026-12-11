#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nodewatch - 遠隔拠点の装置の停止を検知して管理者へ通知する監視デーモン

  1) ping 監視   : fping (無ければ ping) で定期的に死活確認し、
                   連続 N 回無応答で「停止」と判定して通知
  2) ビーコン監視 : 装置が送ってくる UDP ビーコン (I'm Alive) を受信し、
                   一定秒数途絶えたら「停止」と判定して通知
  3) ファイル監視 : 他のプログラム (UECS cnd 受信等) が更新するファイルの
                   更新時刻 (mtime) が一定秒数変わらなければ「停止」と判定して通知

いずれも復旧時には復旧通知 (停止時間つき)、停止が続く間は再通知を行う。
Python 3.9 以上 (AlmaLinux 9 標準の python3) の標準ライブラリのみで動作。
"""
import argparse
import configparser
import glob
import hashlib
import hmac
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
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

VERSION = "1.2.0"
DEFAULT_CONF = "/usr/local/etc/nodewatch/nodewatch.conf"
log = logging.getLogger("nodewatch")

UNKNOWN, UP, DOWN = "UNKNOWN", "UP", "DOWN"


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

    @property
    def label(self):
        return "%s/%s" % (self.site, self.name) if self.site else self.name

    def to_dict(self):
        return {
            "kind": self.kind, "name": self.name, "site": self.site,
            "desc": self.desc, "state": self.state,
            "state_since": self.state_since, "last_ok": self.last_ok,
            "detail": self.detail, "mail_to": list(self.mail_to),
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
        self.sig = None               # 前回の (mtime_ns, inode, size)
        self.mtime = None             # 最終更新時刻 (表示用, 実時刻)
        self.last_change_mono = None  # 更新を確認した時刻 (monotonic)
        self.matched = None

    def probe(self):
        """ファイルを stat して (signature, mtime, 一致ファイル名) を返す。無ければ None"""
        paths = glob.glob(self.path) if glob.has_magic(self.path) else [self.path]
        best = None
        for p in paths:
            try:
                st = os.stat(p)
            except OSError:
                continue
            if best is None or st.st_mtime_ns > best[0][0]:
                best = ((st.st_mtime_ns, st.st_ino, st.st_size), st.st_mtime, p)
        return best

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
        self.status_file = g.get("status_file", "/run/nodewatch/status.json")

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
        # 宛先グループ  [mail_groups]  名前 = アドレス, アドレス, 別グループ名 ...
        self.mail_groups = {}
        if cp.has_section("mail_groups"):
            for k, v in cp["mail_groups"].items():
                self.mail_groups[k] = split_list(v)
        self.subject_prefix = m.get("subject_prefix", "[nodewatch]")

        w = cp["webhook"] if cp.has_section("webhook") else {}
        self.webhook_enabled = cp.getboolean("webhook", "enabled", fallback=False)
        self.webhook_url = w.get("url", "")

        self.ping_targets = []
        self.beacon_targets = []
        self.file_targets = []
        known = {"general", "beacon", "mail", "webhook", "mail_groups"}
        targets_spec = {}
        seen_ids = {}
        for sec in cp.sections():
            if sec in known:
                continue
            s = cp[sec]
            kind, _, name = sec.partition(":")
            name = name.strip()
            site, desc = s.get("site", ""), s.get("description", "")
            targets_spec[sec] = s.get("mail_to", "").strip()
            if kind == "ping" and name:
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
            if t.mail_to_spec:
                t.mail_to = self.resolve_addrs(split_list(t.mail_to_spec), "[%s] mail_to" % sec)
            else:
                t.mail_to = list(self.mail_to)
            if self.mail_enabled and not (t.mail_to or self.mail_always_to):
                raise ValueError("[%s] has no recipients (set [mail] to or mail_to)" % sec)
        if self.mail_enabled and not (self.mail_to or self.mail_always_to):
            log.warning("[mail] to / always_to are empty, so informational notices "
                        "(start/stop etc.) will not be mailed")

    def resolve_addrs(self, items, where, _depth=0):
        """アドレスとグループ名の混在リストをアドレスのリストに展開 (重複除去、順序維持)"""
        out = []
        for it in items:
            if "@" in it:
                out.append(it)
            elif it in self.mail_groups:
                if _depth > 5:
                    raise ValueError("%s: group '%s' is nested too deeply (circular?)" % (where, it))
                out += self.resolve_addrs(self.mail_groups[it], where, _depth + 1)
            else:
                raise ValueError("%s: '%s' is neither a mail address nor a group in [mail_groups]"
                                 % (where, it))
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
        downs = [e for e in batch if e["type"] == "DOWN"]
        ups = [e for e in batch if e["type"] == "UP"]
        reminds = [e for e in batch if e["type"] == "REMIND"]
        infos = [e for e in batch if e["type"] == "INFO"]

        if len(batch) == 1:
            e = batch[0]
            word = {"DOWN": "[DOWN]", "UP": "[RECOVERED]", "REMIND": "[STILL DOWN]", "INFO": "[INFO]"}[e["type"]]
            if e["type"] == "INFO":
                subject = "%s %s %s" % (p, word, e["title"])
            else:
                subject = "%s %s %s (%s)" % (p, word, e["target"]["label"], e["target"]["kind"])
        else:
            parts = []
            if downs:
                parts.append("%d down" % len(downs))
            if reminds:
                parts.append("%d still down" % len(reminds))
            if ups:
                parts.append("%d recovered" % len(ups))
            if infos:
                parts.append("%d info" % len(infos))
            subject = "%s %s" % (p, " / ".join(parts))

        lines = []
        for title, evs in (("* Down detected", downs), ("* Still down", reminds),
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
        lines.append("* Currently down: %d / %d targets" % (len(down_now), len(cur)))
        for t in down_now:
            lines.append("  - %s (%s) since %s, for %s" % (
                t["label"], t["kind"], fmt_ts(t["state_since"]),
                fmt_dur(now() - t["state_since"])))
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
        if e.get("downtime") is not None:
            s += "\n    Downtime: " + fmt_dur(e["downtime"])
        return s

    # ---- 送信 ----
    def dispatch(self, batch):
        if self.cfg.mail_enabled:
            snap = self.snapshot_fn()
            always = set(self.cfg.mail_always_to)
            # 宛先ごとに「自分宛てのイベント」と「自分が担当する対象」を求め、
            # 内容が同じになる宛先はまとめて1通で送る
            groups = {}
            for addr in dict.fromkeys(a for e in batch for a in self.recipients(e)):
                evs = [e for e in batch if addr in self.recipients(e)]
                mine = snap if addr in always else [t for t in snap if addr in t["mail_to"]]
                key = (tuple(id(e) for e in evs), tuple((t["kind"], t["name"]) for t in mine))
                groups.setdefault(key, (evs, mine, []))[2].append(addr)
            for evs, mine, addrs in groups.values():
                subject, body = self.build(evs, mine)
                log.info("mail notification: %s -> %s", subject, ", ".join(addrs))
                self._retry(lambda: self.send_mail(subject, body, addrs), "mail")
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
        return {"type": typ, "ts": now(), "target": td, "detail": detail, "downtime": downtime}

    def _set_down(self, t, detail):
        if t.state == DOWN:
            return
        t.state, t.state_since, t.down_since = DOWN, now(), now()
        t.detail, t.last_notified = detail, now()
        log.warning("DOWN %s (%s): %s", t.label, t.kind, detail)
        self.notifier.send(self._event("DOWN", t, detail))

    def _set_up(self, t, detail=""):
        t.last_ok = now()
        if t.state == UP:
            return
        prev = t.state
        t.state, t.state_since, t.detail = UP, now(), detail
        if prev == DOWN:
            dt = now() - t.down_since
            log.warning("RECOVERED %s (%s) downtime %s", t.label, t.kind, fmt_dur(dt))
            if self.cfg.notify_recovery:
                self.notifier.send(self._event("UP", t, detail, downtime=dt))
        else:
            log.info("UP %s (%s)", t.label, t.kind)
        t.down_since = None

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
                        age = now() - mtime
                        if age <= t.timeout:
                            t.last_change_mono = mono - max(0.0, age)
                    elif sig != t.sig:
                        t.last_change_mono = mono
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
                                       % (fmt_ts(t.last_ok), fmt_dur(t.timeout)))
                ri = self.cfg.reminder_interval
                if ri > 0:
                    for t in self.pings + self.beacons + self.files:
                        if t.state == DOWN and now() - t.last_notified >= ri:
                            t.last_notified = now()
                            self.notifier.send(self._event(
                                "REMIND", t, "down since %s (%s)" % (
                                    fmt_ts(t.down_since), fmt_dur(now() - t.down_since))))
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
    print("%-7s %-6s %-32s %-22s %s" % ("STATE", "KIND", "TARGET", "SINCE", "DETAIL"))
    order = {DOWN: 0, UNKNOWN: 1, UP: 2}
    for t in sorted(st["targets"], key=lambda x: (order.get(x["state"], 9), x["label"])):
        print("%-7s %-6s %-32s %-22s %s" % (t["state"], t["kind"], t["label"],
                                            fmt_ts(t["state_since"]), t.get("detail", "")))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Node monitoring by ping, beacon and file updates")
    ap.add_argument("-c", "--config", default=DEFAULT_CONF)
    ap.add_argument("--check-config", action="store_true", help="validate the configuration and list targets")
    ap.add_argument("--test-mail", action="store_true", help="send a test notification")
    ap.add_argument("--status", action="store_true", help="show current monitoring status")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args()

    fmt = "%(levelname)s %(threadName)s: %(message)s" if os.environ.get("JOURNAL_STREAM") \
        else "%(asctime)s %(levelname)s %(threadName)s: %(message)s"
    logging.basicConfig(level=logging.INFO, format=fmt)

    try:
        cfg = Config(a.config)
    except (OSError, ValueError, configparser.Error) as e:
        log.error("configuration error: %s", e)
        return 2
    log.setLevel(logging.DEBUG if a.verbose else getattr(logging, cfg.log_level, logging.INFO))

    if a.status:
        return print_status(cfg.status_file)

    if a.check_config:
        print("Ping targets: %d" % len(cfg.ping_targets))
        for t in cfg.ping_targets:
            print("  %-30s host=%s fail_threshold=%d" % (t.label, t.host, t.threshold))
        print("Beacon targets: %d (udp %s:%d)" % (len(cfg.beacon_targets), cfg.beacon_listen, cfg.beacon_port))
        for t in cfg.beacon_targets:
            print("  %-30s id=%s source=%s timeout=%ss" % (
                t.label, t.bid, ",".join(sorted(t.sources)) or "(any)", t.timeout))
        print("File targets: %d" % len(cfg.file_targets))
        for t in cfg.file_targets:
            pr = t.probe()
            cur = ("last update %s (%d sec ago)" % (fmt_ts(pr[1]), now() - pr[1])) if pr else "!! file not found"
            print("  %-30s path=%s timeout=%ss  %s" % (t.label, t.path, t.timeout, cur))
        print("Mail: %s" % ("enabled" if cfg.mail_enabled else "disabled"))
        print("  default recipients (to)  : %s" % (", ".join(cfg.mail_to) or "-"))
        print("  all notices (always_to)  : %s" % (", ".join(cfg.mail_always_to) or "-"))
        print("  recipients per target:")
        for t in cfg.ping_targets + cfg.beacon_targets + cfg.file_targets:
            rc = list(dict.fromkeys(t.mail_to + cfg.mail_always_to))
            print("    %-30s %s%s" % (t.label, ", ".join(rc), "" if t.mail_to_spec else "  (default)"))
        print("Webhook: %s" % ("enabled" if cfg.webhook_enabled else "disabled"))
        return 0

    if a.test_mail:
        n = Notifier(cfg, lambda: [])
        ok = True
        if cfg.mail_enabled:
            # 登場する全アドレスへ、そのアドレスに届く対象の一覧を付けて1通ずつ送る
            targets = cfg.ping_targets + cfg.beacon_targets + cfg.file_targets
            addrs = list(dict.fromkeys(cfg.mail_to + cfg.mail_always_to +
                                       [x for t in targets for x in t.mail_to]))
            for addr in addrs:
                mine = targets if addr in cfg.mail_always_to else [t for t in targets if addr in t.mail_to]
                body = ("This is a test notification from nodewatch.\n\n"
                        "This address (%s) will receive notifications for:\n" % addr)
                body += "".join("  - %s (%s)\n" % (t.label, t.kind) for t in mine) or "  (none)\n"
                if addr in cfg.mail_to or addr in cfg.mail_always_to:
                    body += "  + informational notices (start/stop etc.)\n"
                print("sending to %s (%d targets)" % (addr, len(mine)))
                ok &= n._retry(lambda: n.send_mail(cfg.subject_prefix + " Test notification",
                                                   body, [addr]), "mail")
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
