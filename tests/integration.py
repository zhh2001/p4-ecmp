#!/usr/bin/env python3

import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

from scapy.all import Ether, IP, Raw, UDP, sendp


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(__file__).resolve()
PACKETS_PER_STABLE_FLOW = 16
SPREAD_FLOW_COUNT = 64


class BranchSniffer:
    def __init__(
        self, interfaces, destination_port, marker_prefix, include_outgoing=False
    ):
        self.interfaces = interfaces
        self.destination_port = destination_port
        self.marker_prefix = marker_prefix
        self.include_outgoing = include_outgoing
        self.records = []
        self._sockets = []
        self._threads = []
        self._stopping = threading.Event()
        self._lock = threading.Lock()

    def start(self):
        for interface in self.interfaces:
            sock = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(socket.ETH_P_ALL)
            )
            sock.bind((interface, 0))
            sock.settimeout(0.1)
            thread = threading.Thread(
                target=self._capture, args=(interface, sock), daemon=True
            )
            self._sockets.append(sock)
            self._threads.append(thread)
            thread.start()

    def _capture(self, interface, sock):
        while not self._stopping.is_set():
            try:
                data, address = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if (
                not self.include_outgoing
                and len(address) > 2
                and address[2] == socket.PACKET_OUTGOING
            ):
                continue
            try:
                packet = Ether(data)
                if IP not in packet or UDP not in packet or Raw not in packet:
                    continue
                if packet[UDP].dport != self.destination_port:
                    continue
                token = bytes(packet[Raw].load).decode("ascii")
            except (UnicodeDecodeError, ValueError):
                continue
            if not token.startswith(self.marker_prefix):
                continue
            with self._lock:
                self.records.append(
                    {
                        "interface": interface,
                        "token": token,
                        "ttl": packet[IP].ttl,
                        "outgoing": address[2] == socket.PACKET_OUTGOING,
                    }
                )

    def stop(self):
        if self._stopping.is_set():
            return list(self.records)
        self._stopping.set()
        for thread in self._threads:
            thread.join(timeout=1)
        for sock in self._sockets:
            sock.close()
        return list(self.records)


def receiver_main(arguments):
    bind_address, port_text, expected_text, timeout_text = arguments
    port = int(port_text)
    expected = int(expected_text)
    timeout = float(timeout_text)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    sock.setsockopt(socket.IPPROTO_IP, 12, 1)
    sock.bind((bind_address, port))
    sock.settimeout(0.1)
    print("ready", flush=True)

    records = []
    deadline = time.monotonic() + timeout
    quiet_deadline = None
    while time.monotonic() < deadline:
        if quiet_deadline is not None and time.monotonic() >= quiet_deadline:
            break
        try:
            payload, ancillary, _, source = sock.recvmsg(65535, 1024)
        except socket.timeout:
            continue

        ttl = None
        for level, kind, value in ancillary:
            if level == socket.IPPROTO_IP and kind == socket.IP_TTL:
                ttl = struct.unpack("=i", value[:4])[0]
                break
        records.append(
            {
                "token": payload.decode("ascii"),
                "ttl": ttl,
                "source_port": source[1],
            }
        )
        if len(records) >= expected:
            quiet_deadline = time.monotonic() + 0.4

    sock.close()
    print(json.dumps(records, sort_keys=True), flush=True)
    return 0


def sender_main(arguments):
    (
        source_address,
        destination_address,
        destination_port_text,
        marker_prefix,
        stable_port_text,
        spread_base_text,
    ) = arguments
    destination_port = int(destination_port_text)
    stable_port = int(stable_port_text)
    spread_base = int(spread_base_text)

    stable = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stable.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
    stable.bind((source_address, stable_port))
    try:
        for index in range(SPREAD_FLOW_COUNT):
            if index < PACKETS_PER_STABLE_FLOW:
                token = f"{marker_prefix}-stable-{index:03d}".encode("ascii")
                stable.sendto(token, (destination_address, destination_port))

            spread = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                spread.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
                spread.bind((source_address, spread_base + index))
                token = f"{marker_prefix}-spread-{index:03d}".encode("ascii")
                spread.sendto(token, (destination_address, destination_port))
            finally:
                spread.close()
            time.sleep(0.002)
    finally:
        stable.close()
    return 0


def negative_sender_main(arguments):
    interface, source_address, destination_address, source_mac, gateway_mac = arguments
    packets = [
        Ether(src=source_mac, dst=gateway_mac)
        / IP(src=source_address, dst=destination_address, ttl=1)
        / UDP(sport=30000, dport=9999)
        / Raw(b"ecmp-negative-ttl"),
        Ether(src=source_mac, dst=gateway_mac)
        / IP(src=source_address, dst=destination_address, ttl=64, chksum=0)
        / UDP(sport=30001, dport=9999)
        / Raw(b"ecmp-negative-checksum"),
        Ether(src=source_mac, dst=gateway_mac)
        / IP(src=source_address, dst="10.99.0.1", ttl=64)
        / UDP(sport=30002, dport=9999)
        / Raw(b"ecmp-negative-route"),
    ]
    sendp(packets, iface=interface, verbose=False)
    return 0


def terminate_process(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def run_host_process(host, arguments, timeout=8):
    process = host.popen(
        arguments,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        terminate_process(process)
        raise AssertionError(f"{host.name}: {' '.join(arguments)} timed out") from error
    if process.returncode != 0:
        detail = (stderr or stdout).strip()
        raise AssertionError(f"{host.name}: {' '.join(arguments)}: {detail}")
    return stdout


def assert_ping(host, destination):
    output = run_host_process(
        host, ["ping", "-n", "-c", "3", "-W", "1", destination], timeout=6
    )
    match = re.search(r"(\d+) packets transmitted, (\d+) received", output)
    if match is None or match.group(1) != "3" or match.group(2) != "3":
        raise AssertionError(f"{host.name} -> {destination}: incomplete ping\n{output}")


def assert_ping_all(network):
    expected = {"h1": "10.0.1.1", "h2": "10.0.4.2"}
    actual = {name: network.net.get(name).IP() for name in expected}
    if actual != expected:
        raise AssertionError(f"Mininet host IP metadata differs: {actual}")
    loss = network.net.pingAll(timeout="1")
    if loss != 0:
        raise AssertionError(f"Mininet pingAll reported {loss}% packet loss")


def expected_tokens(prefix):
    stable = {
        f"{prefix}-stable-{index:03d}" for index in range(PACKETS_PER_STABLE_FLOW)
    }
    spread = {f"{prefix}-spread-{index:03d}" for index in range(SPREAD_FLOW_COUNT)}
    return stable, spread


def index_capture(records, tokens, direction, location, expected_ttl):
    by_token = defaultdict(list)
    for record in records:
        if record["token"] in tokens:
            by_token[record["token"]].append(record)
    if set(by_token) != tokens:
        missing = sorted(tokens - set(by_token))
        raise AssertionError(
            f"{direction}: {location} capture missed tokens: {missing[:3]}"
        )
    duplicates = {
        token: matches for token, matches in by_token.items() if len(matches) != 1
    }
    if duplicates:
        token, matches = next(iter(duplicates.items()))
        raise AssertionError(
            f"{direction}: {token} appeared multiple times at {location}: {matches}"
        )
    if any(matches[0]["ttl"] != expected_ttl for matches in by_token.values()):
        raise AssertionError(f"{direction}: {location} TTL was not {expected_ttl}")
    return by_token


def start_receiver(host, bind_address, port, expected):
    process = host.popen(
        [
            sys.executable,
            str(SCRIPT),
            "_receiver",
            bind_address,
            str(port),
            str(expected),
            "6",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    readable, _, _ = select.select([process.stdout], [], [], 3)
    if not readable or process.stdout.readline().strip() != "ready":
        terminate_process(process)
        stderr = process.stderr.read().strip()
        raise AssertionError(f"{host.name}: UDP receiver did not start: {stderr}")
    return process


def finish_receiver(process):
    try:
        stdout, stderr = process.communicate(timeout=8)
    except subprocess.TimeoutExpired as error:
        terminate_process(process)
        raise AssertionError("UDP receiver did not finish") from error
    if process.returncode != 0:
        raise AssertionError(f"UDP receiver failed: {stderr.strip()}")
    lines = [line for line in stdout.splitlines() if line]
    if len(lines) != 1:
        raise AssertionError(f"unexpected UDP receiver output: {stdout!r}")
    return json.loads(lines[0])


def run_ecmp_trial(network, direction):
    if direction == "forward":
        source = network.net.get("h1")
        destination = network.net.get("h2")
        source_address = "10.0.1.1"
        destination_address = "10.0.4.2"
        branch_interfaces = ("s2-eth1", "s3-eth1")
        downstream_interfaces = ("s4-eth2", "s4-eth3")
        destination_interface = "s4-eth1"
        destination_port = 9000
        stable_port = 12000
        spread_base = 20000
    else:
        source = network.net.get("h2")
        destination = network.net.get("h1")
        source_address = "10.0.4.2"
        destination_address = "10.0.1.1"
        branch_interfaces = ("s2-eth2", "s3-eth2")
        downstream_interfaces = ("s1-eth2", "s1-eth3")
        destination_interface = "s1-eth1"
        destination_port = 9001
        stable_port = 13000
        spread_base = 21000

    marker_prefix = f"ecmp-{direction}"
    stable_tokens, spread_tokens = expected_tokens(marker_prefix)
    tokens = stable_tokens | spread_tokens
    receiver = start_receiver(
        destination, destination_address, destination_port, len(tokens)
    )
    sniffer = BranchSniffer(branch_interfaces, destination_port, marker_prefix)
    downstream_sniffer = BranchSniffer(
        downstream_interfaces, destination_port, marker_prefix
    )
    destination_sniffer = BranchSniffer(
        (destination_interface,), destination_port, marker_prefix, include_outgoing=True
    )
    try:
        sniffer.start()
        downstream_sniffer.start()
        destination_sniffer.start()
        run_host_process(
            source,
            [
                sys.executable,
                str(SCRIPT),
                "_sender",
                source_address,
                destination_address,
                str(destination_port),
                marker_prefix,
                str(stable_port),
                str(spread_base),
            ],
        )
        received = finish_receiver(receiver)
        branch_records = sniffer.stop()
        downstream_records = downstream_sniffer.stop()
        destination_records = destination_sniffer.stop()
    finally:
        terminate_process(receiver)
        sniffer.stop()
        downstream_sniffer.stop()
        destination_sniffer.stop()

    received_counts = Counter(record["token"] for record in received)
    if set(received_counts) != tokens or any(
        count != 1 for count in received_counts.values()
    ):
        raise AssertionError(
            f"{direction}: destination tokens differ: "
            f"got {len(received_counts)}, expected {len(tokens)}; "
            f"branch records={len(branch_records)}, "
            f"downstream records={len(downstream_records)}, "
            f"destination egress records={len(destination_records)}"
        )
    invalid_ttls = [record for record in received if record["ttl"] != 61]
    if invalid_ttls:
        raise AssertionError(
            f"{direction}: destination TTL was not 61: {invalid_ttls[:3]}"
        )

    by_token = index_capture(branch_records, tokens, direction, "branch", 63)
    index_capture(downstream_records, tokens, direction, "downstream", 62)
    index_capture(destination_records, tokens, direction, "destination egress", 61)

    stable_branches = {by_token[token][0]["interface"] for token in stable_tokens}
    if len(stable_branches) != 1:
        raise AssertionError(f"{direction}: one flow used {sorted(stable_branches)}")
    spread_branches = {by_token[token][0]["interface"] for token in spread_tokens}
    if spread_branches != set(branch_interfaces):
        raise AssertionError(
            f"{direction}: distinct flows used {sorted(spread_branches)}, "
            f"want both {sorted(branch_interfaces)}"
        )

    counts = Counter(records[0]["interface"] for records in by_token.values())
    return counts, next(iter(stable_branches))


def run_negative_checks(network):
    h1 = network.net.get("h1")
    ingress_sniffer = BranchSniffer(
        ("s1-eth1",), 9999, "ecmp-negative", include_outgoing=True
    )
    branch_sniffer = BranchSniffer(("s2-eth1", "s3-eth1"), 9999, "ecmp-negative")
    ingress_sniffer.start()
    branch_sniffer.start()
    try:
        run_host_process(
            h1,
            [
                sys.executable,
                str(SCRIPT),
                "_negative_sender",
                h1.defaultIntf().name,
                "10.0.1.1",
                "10.0.4.2",
                "02:00:00:00:01:01",
                "02:00:00:01:01:01",
            ],
        )
        time.sleep(0.3)
    finally:
        ingress_records = ingress_sniffer.stop()
        branch_records = branch_sniffer.stop()

    expected = {
        "ecmp-negative-ttl",
        "ecmp-negative-checksum",
        "ecmp-negative-route",
    }
    observed = Counter(
        record["token"] for record in ingress_records if not record["outgoing"]
    )
    if set(observed) != expected or any(count != 1 for count in observed.values()):
        raise AssertionError(f"invalid-packet ingress witness differed: {observed}")
    reflected = [record for record in ingress_records if record["outgoing"]]
    if branch_records or reflected:
        raise AssertionError(
            f"invalid packets were forwarded: branches={branch_records}, "
            f"source link={reflected}"
        )


def process_exists(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def assert_cleanup(pids, interfaces, run_dir):
    time.sleep(0.1)
    failures = []
    alive = [pid for pid in pids if process_exists(pid)]
    if alive:
        failures.append(f"processes still alive: {alive}")
    present = [name for name in interfaces if Path("/sys/class/net", name).exists()]
    if present:
        failures.append(f"interfaces still present: {present}")
    for port in range(50051, 50055):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.1)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                failures.append(f"P4Runtime port {port} is still open")
    if run_dir.exists():
        failures.append(f"temporary directory still exists: {run_dir}")
    if failures:
        raise AssertionError("; ".join(failures))


def integration_main():
    sys.path.insert(0, str(ROOT / "mininet"))
    from topology import EcmpNetwork

    network = EcmpNetwork()
    pids = set()
    interfaces = set()
    run_dir = network.run_dir
    try:
        network.start()
        pids.update(node.pid for node in network.net.hosts + network.net.switches)
        pids.update(switch.process.pid for switch in network.switches.values())

        summary = network.program(
            ROOT / "build" / "ecmp-controller",
            ROOT / "build" / "ecmp.p4info.txtpb",
            ROOT / "build" / "ecmp.json",
        )
        if summary != "programmed 4 switches":
            raise AssertionError(f"unexpected controller output: {summary!r}")
        if any(
            switch.process.poll() is not None for switch in network.switches.values()
        ):
            raise AssertionError("a BMv2 switch exited after pipeline installation")

        assert_ping_all(network)
        assert_ping(network.net.get("h1"), "10.0.4.2")
        assert_ping(network.net.get("h2"), "10.0.1.1")
        forward_counts, forward_stable = run_ecmp_trial(network, "forward")
        reverse_counts, reverse_stable = run_ecmp_trial(network, "reverse")
        run_negative_checks(network)

        print("pipeline and table entries installed on 4 switches")
        print(
            f"forward paths: {dict(sorted(forward_counts.items()))}; stable={forward_stable}"
        )
        print(
            f"reverse paths: {dict(sorted(reverse_counts.items()))}; stable={reverse_stable}"
        )
        print(
            "bidirectional connectivity, flow stability, no duplication, and TTL checks passed"
        )
    finally:
        interfaces.update(
            intf.name
            for node in network.net.hosts + network.net.switches
            for port, intf in node.intfs.items()
            if port != 0
        )
        pids.update(
            node.pid
            for node in network.net.hosts + network.net.switches
            if node.pid is not None
        )
        pids.update(
            switch.process.pid
            for switch in network.switches.values()
            if switch.process is not None
        )
        try:
            network.stop()
        finally:
            assert_cleanup(pids, interfaces, run_dir)
    print("cleanup checks passed")
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "_receiver":
        return receiver_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "_sender":
        return sender_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] == "_negative_sender":
        return negative_sender_main(sys.argv[2:])
    if len(sys.argv) != 1:
        raise SystemExit(f"usage: {sys.argv[0]}")
    return integration_main()


if __name__ == "__main__":
    raise SystemExit(main())
