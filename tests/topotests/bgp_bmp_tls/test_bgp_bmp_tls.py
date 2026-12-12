#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# BMP over TLS (draft-hmntsharma-grow-bmp-over-tls).
#
#   +---------+          +------+          +------+
#   | station |----s1----|  R1  |----------|  R2  |
#   +---------+          +------+          +------+
#
# R1 monitors its session to R2 and sends BMP to a TLS monitoring station.
# Both connection directions are covered:
#   - router initiated ("bmp connect ... tls"): R1 is the TLS client,
#   - station initiated ("bmp listener ... tls"): R1 is the TLS server.
# Certificates come from a private root CA generated for the test; a second,
# unrelated CA provides the certificates that must be rejected.

import functools
import json
import os
import re
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

STATION_IP = "192.0.2.10"
R1_IP = "192.0.2.1"
STATION = os.path.join(CWD, "bmps_station.py")


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_host("station", "{}/24".format(STATION_IP), "via {}".format(R1_IP))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["station"])

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth1", "r2-eth0")


def _openssl(*args):
    subprocess.run(["openssl"] + list(args), check=True, capture_output=True)


def make_pki(pki):
    """Private root CA plus leaf certificates, and an unrelated rogue CA."""
    os.makedirs(pki, exist_ok=True)

    def ca(name):
        _openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
            "-keyout", os.path.join(pki, name + ".key"),
            "-out", os.path.join(pki, name + ".crt"),
            "-subj", "/O=BMPS topotest/CN={} root".format(name),
        )  # fmt: skip

    def leaf(name, cn, san, issuer):
        base = os.path.join(pki, name)
        with open(base + ".ext", "w") as f:
            f.write("subjectAltName={}\n".format(san))
            f.write("extendedKeyUsage=serverAuth,clientAuth\n")
        _openssl(
            "req", "-new", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", base + ".key", "-out", base + ".csr",
            "-subj", "/O=BMPS topotest/CN={}".format(cn),
        )  # fmt: skip
        _openssl(
            "x509", "-req", "-in", base + ".csr", "-days", "2",
            "-CA", os.path.join(pki, issuer + ".crt"),
            "-CAkey", os.path.join(pki, issuer + ".key"),
            "-CAcreateserial", "-extfile", base + ".ext", "-out", base + ".crt",
        )  # fmt: skip

    ca("ca")
    ca("rogue-ca")
    leaf("station", "station", "IP:{}".format(STATION_IP), "ca")
    leaf("r1", "r1", "DNS:r1.example,IP:{}".format(R1_IP), "ca")
    leaf("rogue", "station", "IP:{}".format(STATION_IP), "rogue-ca")

    # bgpd drops privileges, it must still be able to read its key
    os.chmod(pki, 0o755)
    for f in os.listdir(pki):
        os.chmod(os.path.join(pki, f), 0o644)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    make_pki(os.path.join(tgen.logdir, "pki"))

    for rname, router in tgen.routers().items():
        logger.info("Loading router %s" % rname)
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
        )

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def pki(name):
    return os.path.join(get_topogen().logdir, "pki", name)


def bmp_cfg(*lines):
    cfg = [
        "configure terminal",
        "router bgp 65501",
        "bmp targets station",
        "bmp tls certificate {} key {}".format(pki("r1.crt"), pki("r1.key")),
        "bmp tls ca-file {}".format(pki("ca.crt")),
        "bmp monitor ipv4 unicast pre-policy",
    ]
    get_topogen().gears["r1"].vtysh_cmd("\n".join(cfg + list(lines)))


def start_station(name, mode, port, cert="station", extra=()):
    tgen = get_topogen()
    output = os.path.join(tgen.logdir, "station", "{}.json".format(name))
    if os.path.exists(output):
        os.unlink(output)
    address = STATION_IP if mode == "server" else R1_IP
    cmd = [
        sys.executable, STATION, "--mode", mode, "--address", address,
        "--port", str(port), "--cert", pki(cert + ".crt"),
        "--key", pki(cert + ".key"), "--ca", pki("ca.crt"),
        "--output", output,
    ] + list(extra)  # fmt: skip
    logger.info("station: %s", " ".join(cmd))
    return tgen.gears["station"].popen(cmd), output


def station_result(proc, output, timeout=60):
    proc.wait(timeout=timeout)
    with open(output) as f:
        result = json.load(f)
    logger.info("station result: %s", json.dumps(result, indent=2))
    return result


def show_bmp():
    return get_topogen().gears["r1"].vtysh_cmd("show bmp")


def tls_counters():
    m = re.search(r"TLS handshakes: (\d+) succeeded, (\d+) failed", show_bmp())
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expected = {"peers": {"192.168.0.2": {"state": "Established", "pfxRcd": 2}}}
    test_func = functools.partial(
        topotest.router_json_cmp,
        tgen.gears["r1"],
        "show bgp ipv4 unicast summary json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: session to r2 did not establish"


def test_bmp_tls_router_initiated():
    """R1 connects, both sides authenticate, Initiation comes first."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    proc, output = start_station(
        "router-initiated", "server", 1791, extra=["--timeout", "60"]
    )
    bmp_cfg(
        "bmp connect {} port 1791 min-retry 100 max-retry 1000 tls".format(STATION_IP)
    )

    def _up():
        out = show_bmp()
        if "TLS {}:1791: TLSv1.3".format(STATION_IP) not in out:
            return "TLS session not up"
        return None

    _, result = topotest.run_and_expect(_up, None, count=30, wait=1)
    assert result is None, show_bmp()

    # the configuration survives a round trip through running-config
    running = tgen.gears["r1"].vtysh_cmd("show running-config")
    assert "bmp connect {} port 1791".format(STATION_IP) in running
    assert "max-retry 1000 tls" in running
    assert "bmp tls ca-file {}".format(pki("ca.crt")) in running

    # removing the connection must end the TLS session with close_notify
    bmp_cfg(
        "no bmp connect {} port 1791 min-retry 100 max-retry 1000 tls".format(
            STATION_IP
        )
    )
    result = station_result(proc, output)

    assert "error" not in result, result.get("error")
    assert result.get("closed_by_router"), "no clean TLS close from r1"
    assert result["tls"]["version"] == "TLSv1.3"
    assert result["tls"]["peer_subject"]["commonName"] == "r1"
    assert result["messages"][0] == "initiation", result["messages"]
    assert "peer-up" in result["messages"]
    assert result["messages"].count("route-monitoring") >= 2


def test_bmp_tls_untrusted_station_rejected():
    """A station certificate from another CA never receives BMP data."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _, failed_before = tls_counters()
    proc, output = start_station(
        "untrusted-station",
        "server",
        1792,
        cert="rogue",
        extra=["--timeout", "8", "--keep-listening"],
    )
    bmp_cfg(
        "bmp connect {} port 1792 min-retry 100 max-retry 1000 tls".format(STATION_IP)
    )
    result = station_result(proc, output)
    bmp_cfg(
        "no bmp connect {} port 1792 min-retry 100 max-retry 1000 tls".format(
            STATION_IP
        )
    )

    assert result["messages"] == [], "BMP data sent to an untrusted station"
    assert result.get("rejected_handshakes"), "r1 never tried to connect"
    _, failed_after = tls_counters()
    assert failed_after > failed_before, show_bmp()

    log = tgen.gears["r1"].cmd("cat {}/r1/bgpd.log".format(tgen.logdir))
    assert "certificate verification failed" in log


def test_bmp_tls_station_initiated():
    """The station connects to R1's TLS listener and checks R1's name."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    bmp_cfg("bmp listener {} port 1793 tls".format(R1_IP))

    def _connect():
        proc, output = start_station(
            "station-initiated",
            "client",
            1793,
            extra=["--expect-name", "r1.example", "--stop-after", "route-monitoring"],
        )
        result = station_result(proc, output)
        return None if "error" not in result else result["error"]

    # the listener may need a moment to come up
    _, error = topotest.run_and_expect(_connect, None, count=5, wait=1)
    assert error is None, error

    with open(os.path.join(tgen.logdir, "station", "station-initiated.json")) as f:
        result = json.load(f)
    assert result["tls"]["version"] == "TLSv1.3"
    assert result["messages"][0] == "initiation", result["messages"]
    assert "peer-up" in result["messages"]
    assert "route-monitoring" in result["messages"]


def test_bmp_tls_listener_rejects_untrusted_client():
    """A station with a certificate from another CA is refused."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    proc, output = start_station(
        "untrusted-client",
        "client",
        1793,
        cert="rogue",
        extra=["--expect-name", "r1.example", "--timeout", "8"],
    )
    result = station_result(proc, output)

    assert result["messages"] == [], "BMP data sent to an untrusted station"
    assert "error" in result, "untrusted station was not rejected"

    bmp_cfg("no bmp listener {} port 1793 tls".format(R1_IP))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
