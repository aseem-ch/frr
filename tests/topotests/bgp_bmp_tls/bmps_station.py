#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Minimal BMP over TLS (BMPS) monitoring station used to test
# draft-hmntsharma-grow-bmp-over-tls in bgpd.
#
#   server mode: the router connects ("bmp connect ... tls")
#   client mode: the station connects ("bmp listener ... tls")
#
# Every received BMP message is decoded down to its common header (and the
# Initiation TLVs), and a JSON summary is written when the session ends or
# the stop condition is met.

import argparse
import json
import socket
import ssl
import struct
import sys
import time

BMP_TYPES = {
    0: "route-monitoring",
    1: "statistics-report",
    2: "peer-down",
    3: "peer-up",
    4: "initiation",
    5: "termination",
    6: "route-mirroring",
}
INIT_TLVS = {0: "string", 1: "sysDescr", 2: "sysName"}


def parse_initiation(body):
    tlvs = {}
    while len(body) >= 4:
        t, length = struct.unpack("!HH", body[:4])
        tlvs[INIT_TLVS.get(t, str(t))] = body[4 : 4 + length].decode(errors="replace")
        body = body[4 + length :]
    return tlvs


def make_context(args, server_side):
    purpose = ssl.Purpose.CLIENT_AUTH if server_side else ssl.Purpose.SERVER_AUTH
    ctx = ssl.create_default_context(purpose, cafile=args.ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    ctx.verify_mode = ssl.CERT_REQUIRED
    if server_side:
        ctx.check_hostname = False
    else:
        ctx.check_hostname = args.expect_name is not None
    return ctx


def receive(conn, args, summary):
    buf = b""
    deadline = time.monotonic() + args.timeout
    conn.settimeout(1.0)
    while time.monotonic() < deadline:
        try:
            data = conn.recv(65536)
        except socket.timeout:
            continue
        except (ssl.SSLError, OSError) as e:
            summary["error"] = "receive: %s" % e
            return
        if not data:
            summary["closed_by_router"] = True
            return
        buf += data
        while len(buf) >= 6:
            version, length, mtype = struct.unpack("!BIB", buf[:6])
            if version != 3 or length < 6:
                summary["error"] = "bad BMP header %r" % buf[:6]
                return
            if len(buf) < length:
                break
            body, buf = buf[6:length], buf[length:]
            name = BMP_TYPES.get(mtype, str(mtype))
            summary["messages"].append(name)
            if mtype == 4:
                summary["initiation"] = parse_initiation(body)
            if args.stop_after and name == args.stop_after:
                summary["counts"] = {
                    n: summary["messages"].count(n) for n in set(summary["messages"])
                }
                return
    summary["timed_out"] = True


def run(args):
    summary = {"mode": args.mode, "messages": [], "tls": None}
    server_side = args.mode == "server"
    try:
        ctx = make_context(args, server_side)
    except (ssl.SSLError, OSError) as e:
        summary["error"] = "tls setup: %s" % e
        return summary

    family = socket.AF_INET6 if ":" in args.address else socket.AF_INET
    if server_side:
        lsock = socket.socket(family, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind((args.address, args.port))
        lsock.listen(4)
        print("listening on %s:%d" % (args.address, args.port), file=sys.stderr)
        sys.stderr.flush()
        deadline = time.monotonic() + args.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                summary["error"] = "no successful handshake with the router"
                return summary
            lsock.settimeout(remaining)
            try:
                raw, peer = lsock.accept()
            except socket.timeout:
                summary["error"] = "no connection from the router"
                return summary
            summary["peer"] = "%s:%d" % peer[:2]
            try:
                # a TCP close without TLS close_notify is reported as an error
                conn = ctx.wrap_socket(
                    raw, server_side=True, suppress_ragged_eofs=False
                )
                break
            except (ssl.SSLError, OSError) as e:
                summary.setdefault("rejected_handshakes", []).append(str(e))
                raw.close()
                if not args.keep_listening:
                    summary["error"] = "handshake: %s" % e
                    return summary
    else:
        try:
            raw = socket.create_connection((args.address, args.port), timeout=10)
        except OSError as e:
            summary["error"] = "connect: %s" % e
            return summary
        summary["peer"] = "%s:%d" % (args.address, args.port)
        try:
            conn = ctx.wrap_socket(
                raw, server_hostname=args.expect_name, suppress_ragged_eofs=False
            )
        except (ssl.SSLError, OSError) as e:
            summary["error"] = "handshake: %s" % e
            return summary

    peer_cert = conn.getpeercert()
    summary["tls"] = {
        "version": conn.version(),
        "cipher": conn.cipher()[0],
        "peer_subject": dict(x[0] for x in peer_cert.get("subject", ())),
    }
    receive(conn, args, summary)
    try:
        conn.close()
    except OSError:
        pass
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=["server", "client"], default="server")
    p.add_argument("--address", default="127.0.0.1")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--ca", required=True)
    p.add_argument(
        "--expect-name", help="client mode: name to verify in the router certificate"
    )
    p.add_argument("--timeout", type=float, default=30)
    p.add_argument("--stop-after", help="stop after this BMP message type")
    p.add_argument(
        "--keep-listening",
        action="store_true",
        help="server mode: keep accepting after a failed handshake",
    )
    p.add_argument("--output", help="write the JSON summary here (default stdout)")
    args = p.parse_args()

    summary = run(args)
    out = json.dumps(summary, indent=2, sort_keys=True)
    if args.output:
        with open(args.output, "w") as f:
            f.write(out + "\n")
    else:
        print(out)
    return 1 if "error" in summary else 0


if __name__ == "__main__":
    sys.exit(main())
