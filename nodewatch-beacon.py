#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nodewatch-beacon - nodewatch へ毎秒 I'm Alive ビーコンを送る送信側スクリプト
(Linux 系の装置や、動作確認用)

  例) nodewatch-beacon.py --server 192.0.2.5 --id osaka-plc01
      nodewatch-beacon.py --server 192.0.2.5 --id osaka-plc01 --key 共有鍵
"""
import argparse
import hashlib
import hmac
import json
import socket
import sys
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True, help="nodewatch サーバのアドレス")
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--id", required=True, help="nodewatch.conf の [beacon:*] の id")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--key", default="", help="shared_key (設定時は署名付きJSONで送信)")
    ap.add_argument("--count", type=int, default=0, help="送信回数 (0=無限)")
    a = ap.parse_args()

    addr = socket.getaddrinfo(a.server, a.port, 0, socket.SOCK_DGRAM)[0]
    sock = socket.socket(addr[0], socket.SOCK_DGRAM)
    n = 0
    next_t = time.monotonic()
    while a.count == 0 or n < a.count:
        if a.key:
            ts = int(time.time())
            sig = hmac.new(a.key.encode(), ("%s|%d" % (a.id, ts)).encode(), hashlib.sha256).hexdigest()
            payload = json.dumps({"id": a.id, "ts": ts, "sig": sig})
        else:
            payload = "ALIVE %s" % a.id
        try:
            sock.sendto(payload.encode(), addr[4])
        except OSError as e:
            print("send error: %s" % e, file=sys.stderr)
        n += 1
        next_t += a.interval
        time.sleep(max(0, next_t - time.monotonic()))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
