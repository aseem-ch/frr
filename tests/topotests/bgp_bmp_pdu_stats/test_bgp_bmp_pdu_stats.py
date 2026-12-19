#!/usr/bin/env python
# SPDX-License-Identifier: ISC
"""
BMP Statistics Report types 44-53 (draft-choudhary-grow-bmp-bgp-msg-stats).

    +---------+          +------+          +------+
    | station |----s1----|  R1  |----------|  R2  |
    +---------+          +------+          +------+

R1 monitors its BGP session with R2. The station records Statistics Reports
and checks the provisional PDU counters, Loc-RIB omission, growth over time,
and survival across a session flap.
"""

import json
import os
import sys
import time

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
STATION = os.path.join(CWD, "bmp_stats_station.py")
PEER_IP = "192.168.0.2"

PDU_TYPES = {
    44: 8,
    45: 8,
    46: 4,
    47: 4,
    48: 4,
    49: 4,
    50: 4,
    51: 4,
    52: 8,
    53: 8,
}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_host("station", "{}/24".format(STATION_IP), "via {}".format(R1_IP))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["station"])

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth1", "r2-eth0")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        logger.info("Loading router %s" % rname)
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
        )

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _log_path():
    tgen = get_topogen()
    return os.path.join(tgen.logdir, "station", "bmp-stats.log")


def _start_station():
    tgen = get_topogen()
    log_path = _log_path()
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    if os.path.exists(log_path):
        os.unlink(log_path)
    cmd = [
        sys.executable,
        STATION,
        "-a",
        STATION_IP,
        "-p",
        "1789",
        "-l",
        log_path,
    ]
    logger.info("station: %s", " ".join(cmd))
    tgen.gears["station"].popen(cmd)


def _read_reports():
    path = _log_path()
    if not os.path.exists(path):
        return []
    reports = []
    with open(path) as log:
        for line in log:
            line = line.strip()
            if not line:
                continue
            reports.append(json.loads(line))
    return reports


def _latest(peer_ip, reports=None):
    reports = _read_reports() if reports is None else reports
    matched = [r for r in reports if r.get("peer_ip") == peer_ip]
    return matched[-1] if matched else None


def _stat_map(report):
    return {item["type"]: item for item in report["stats"]}


def _wait_for(predicate, timeout=30, interval=0.5):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    return last


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _start_station()

    def _established():
        out = tgen.gears["r1"].vtysh_cmd("show bgp neighbors 192.168.0.2 json", isjson=True)
        peer = out.get("192.168.0.2", {})
        return peer.get("bgpState") == "Established"

    assert _wait_for(_established, timeout=60), "BGP session did not establish"


def test_peer_pdu_stats_types_and_lengths():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _peer_report_with_updates():
        report = _latest(PEER_IP)
        if not report:
            return None
        stats = _stat_map(report)
        if 44 not in stats or 45 not in stats:
            return None
        # The first report can precede the initial UPDATE exchange.
        if stats[44]["value"] < 1 or stats[45]["value"] < 1:
            return None
        return report

    report = _wait_for(_peer_report_with_updates, timeout=30)
    assert report, "no Statistics Report with UPDATE counters for the BGP peer"
    assert report["o_flag"] is False

    stats = _stat_map(report)
    for stat_type, expected_len in PDU_TYPES.items():
        assert stat_type in stats, "missing Stat Type {}".format(stat_type)
        assert stats[stat_type]["len"] == expected_len
        assert stats[stat_type]["value"] is not None

    # OPEN and the first UPDATE/KEEPALIVE exchange are included in the totals.
    assert stats[52]["value"] >= stats[44]["value"] + stats[46]["value"]
    assert stats[53]["value"] >= stats[45]["value"] + stats[47]["value"]
    assert stats[46]["value"] >= 1
    assert stats[47]["value"] >= 1


def test_loc_rib_omits_pdu_stats():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    report = _wait_for(lambda: _latest("loc-rib"), timeout=20)
    assert report, "no Loc-RIB Statistics Report"
    assert report["peer_type"] == 3

    stats = _stat_map(report)
    for stat_type in PDU_TYPES:
        assert stat_type not in stats, "Loc-RIB report included Stat Type {}".format(
            stat_type
        )
    assert 8 in stats


def test_counters_increase_and_survive_flap():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    before = _wait_for(lambda: _latest(PEER_IP), timeout=20)
    assert before
    before_stats = _stat_map(before)

    def _grown():
        report = _latest(PEER_IP)
        if not report:
            return None
        stats = _stat_map(report)
        if stats[46]["value"] > before_stats[46]["value"] and stats[47]["value"] > before_stats[47]["value"]:
            return report
        return None

    grown = _wait_for(_grown, timeout=20)
    assert grown, "KEEPALIVE counters did not increase"
    grown_stats = _stat_map(grown)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65501\nneighbor 192.168.0.2 shutdown\n"
    )

    def _down():
        out = r1.vtysh_cmd("show bgp neighbors 192.168.0.2 json", isjson=True)
        return out.get("192.168.0.2", {}).get("bgpState") != "Established"

    assert _wait_for(_down, timeout=20), "session did not go down"

    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65501\nno neighbor 192.168.0.2 shutdown\n"
    )

    def _up():
        out = r1.vtysh_cmd("show bgp neighbors 192.168.0.2 json", isjson=True)
        return out.get("192.168.0.2", {}).get("bgpState") == "Established"

    assert _wait_for(_up, timeout=60), "session did not re-establish"

    reports_before = len([r for r in _read_reports() if r.get("peer_ip") == PEER_IP])

    def _after_flap():
        reports = [r for r in _read_reports() if r.get("peer_ip") == PEER_IP]
        if len(reports) <= reports_before:
            return None
        latest = reports[-1]
        stats = _stat_map(latest)
        if 52 not in stats or 53 not in stats:
            return None
        # Peer Down must not reset the counters. New PDUs after the flap
        # make the totals larger than the pre-flap snapshot.
        if (
            stats[52]["value"] > grown_stats[52]["value"]
            and stats[53]["value"] > grown_stats[53]["value"]
            and stats[46]["value"] >= grown_stats[46]["value"]
            and stats[44]["value"] >= grown_stats[44]["value"]
        ):
            return latest
        return None

    after = _wait_for(_after_flap, timeout=30)
    assert after, "PDU counters were reset by the session flap or did not continue"
