#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""BMP station that records Statistics Report TLVs as JSON lines."""

import argparse
import json
import socket
import struct
import sys

BMP_HDR = struct.Struct("!BIB")
PEER_HDR = struct.Struct("!BB8s16sI4sII")
STAT_HDR = struct.Struct("!HH")


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def peer_address(peer_type, flags, raw):
    if peer_type == 3:
        return "loc-rib"
    if flags & 0x80:
        return socket.inet_ntop(socket.AF_INET6, raw)
    return socket.inet_ntop(socket.AF_INET, raw[-4:])


def parse_stats(body):
    if len(body) < PEER_HDR.size + 4:
        return None
    peer_type, flags, _rd, addr, asn, _rid, _sec, _usec = PEER_HDR.unpack_from(body)
    offset = PEER_HDR.size
    (count,) = struct.unpack_from("!I", body, offset)
    offset += 4
    stats = []
    for _ in range(count):
        if offset + STAT_HDR.size > len(body):
            break
        stat_type, stat_len = STAT_HDR.unpack_from(body, offset)
        offset += STAT_HDR.size
        value_bytes = body[offset : offset + stat_len]
        offset += stat_len
        value = None
        if stat_len == 4 and len(value_bytes) == 4:
            value = struct.unpack("!I", value_bytes)[0]
        elif stat_len == 8 and len(value_bytes) == 8:
            value = struct.unpack("!Q", value_bytes)[0]
        stats.append({"type": stat_type, "len": stat_len, "value": value})
    return {
        "bmp_log_type": "stats",
        "peer_type": peer_type,
        "peer_ip": peer_address(peer_type, flags, addr),
        "peer_asn": asn,
        "o_flag": bool(flags & 0x10),
        "stats": stats,
    }


def handle(conn, log_path):
    while True:
        hdr = recv_exact(conn, BMP_HDR.size)
        if hdr is None:
            return
        version, length, msg_type = BMP_HDR.unpack(hdr)
        if version != 3 or length < BMP_HDR.size:
            return
        body = recv_exact(conn, length - BMP_HDR.size)
        if body is None:
            return
        if msg_type != 1:
            continue
        record = parse_stats(body)
        if record is None:
            continue
        with open(log_path, "a") as log:
            log.write(json.dumps(record) + "\n")
            log.flush()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-a", default="0.0.0.0")
    parser.add_argument("-p", type=int, default=1789)
    parser.add_argument("-l", required=True)
    args = parser.parse_args()

    open(args.l, "w").close()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.a, args.p))
    server.listen(4)
    while True:
        conn, _addr = server.accept()
        try:
            handle(conn, args.l)
        finally:
            conn.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
