#!/usr/bin/env python3

import argparse
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import Switch
from mininet.topo import Topo


ROOT = Path(__file__).resolve().parents[1]

HOSTS = {
    "h1": {
        "address": "10.0.1.1/24",
        "mac": "02:00:00:00:01:01",
        "remote": "10.0.4.0/24",
        "gateway": "10.0.1.254",
        "gateway_mac": "02:00:00:01:01:01",
    },
    "h2": {
        "address": "10.0.4.2/24",
        "mac": "02:00:00:00:04:02",
        "remote": "10.0.1.0/24",
        "gateway": "10.0.4.254",
        "gateway_mac": "02:00:00:04:01:01",
    },
}


def switch_mac(device_id, port):
    return f"02:00:00:{device_id:02x}:{port:02x}:01"


def communicate(process, timeout):
    try:
        return process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
        raise


class Bmv2Switch(Switch):
    def __init__(self, name, device_id, grpc_port, run_dir, **params):
        super().__init__(name, **params)
        self.device_id = int(device_id)
        self.grpc_port = int(grpc_port)
        self.thrift_port = 9090 + self.device_id
        self.run_dir = Path(run_dir)
        self.process = None
        self.log_file = None

    def start(self, controllers):
        command = [
            "simple_switch_grpc",
            "--device-id",
            str(self.device_id),
            "--thrift-port",
            str(self.thrift_port),
            "--no-p4",
            "--notifications-addr",
            f"ipc://{self.run_dir}/{self.name}-notifications.ipc",
            "-L",
            "warn",
        ]

        for port, intf in sorted(self.intfs.items()):
            if port == 0:
                continue
            intf.setMAC(switch_mac(self.device_id, port))
            offload = self.popen(
                [
                    "ethtool",
                    "-K",
                    intf.name,
                    "rx",
                    "off",
                    "tx",
                    "off",
                    "sg",
                    "off",
                    "tso",
                    "off",
                    "gso",
                    "off",
                    "gro",
                    "off",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            stdout, stderr = communicate(offload, timeout=3)
            if offload.returncode != 0:
                detail = (stderr or stdout).strip()
                raise RuntimeError(f"{self.name}: disable offloads on {intf}: {detail}")
            command.extend(["-i", f"{port}@{intf.name}"])

        command.extend(["--", "--grpc-server-addr", f"127.0.0.1:{self.grpc_port}"])
        log_path = self.run_dir / f"{self.name}.log"
        self.log_file = log_path.open("w", encoding="utf-8")
        self.process = self.popen(
            command, stdout=self.log_file, stderr=subprocess.STDOUT
        )

    def stop(self, deleteIntfs=True):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=3)
            self.process = None
        if self.log_file is not None:
            self.log_file.close()
            self.log_file = None
        super().stop(deleteIntfs)

    def log_tail(self):
        path = self.run_dir / f"{self.name}.log"
        if not path.exists():
            return ""
        return "\n".join(path.read_text(encoding="utf-8").splitlines()[-20:])


class EcmpTopo(Topo):
    def build(self, run_dir):
        h1 = self.addHost(
            "h1", ip=HOSTS["h1"]["address"], mac=HOSTS["h1"]["mac"]
        )
        h2 = self.addHost(
            "h2", ip=HOSTS["h2"]["address"], mac=HOSTS["h2"]["mac"]
        )
        switches = {
            name: self.addSwitch(
                name,
                cls=Bmv2Switch,
                device_id=device_id,
                grpc_port=50050 + device_id,
                run_dir=run_dir,
            )
            for device_id, name in enumerate(("s1", "s2", "s3", "s4"), 1)
        }

        self.addLink(h1, switches["s1"], port1=0, port2=1)
        self.addLink(switches["s1"], switches["s2"], port1=2, port2=1)
        self.addLink(switches["s1"], switches["s3"], port1=3, port2=1)
        self.addLink(switches["s2"], switches["s4"], port1=2, port2=2)
        self.addLink(switches["s3"], switches["s4"], port1=2, port2=3)
        self.addLink(switches["s4"], h2, port1=1, port2=0)


class EcmpNetwork:
    def __init__(self):
        self._tempdir = tempfile.TemporaryDirectory(prefix="p4-ecmp-")
        self.run_dir = Path(self._tempdir.name)
        self.net = Mininet(
            topo=EcmpTopo(run_dir=self.run_dir),
            controller=None,
            build=False,
            autoStaticArp=False,
        )
        self._started = False

    @property
    def switches(self):
        return {switch.name: switch for switch in self.net.switches}

    def start(self):
        if os.geteuid() != 0:
            raise RuntimeError("Mininet must run as root; use make run or make test")
        self._started = True
        self.net.start()
        self._configure_hosts()
        self._wait_for_switches()
        return self

    def _configure_hosts(self):
        for name, config in HOSTS.items():
            host = self.net.get(name)
            intf = host.defaultIntf().name
            commands = [
                ["ip", "addr", "flush", "dev", intf],
                ["ip", "link", "set", "dev", intf, "up"],
                [
                    "ethtool",
                    "-K",
                    intf,
                    "rx",
                    "off",
                    "tx",
                    "off",
                    "sg",
                    "off",
                    "tso",
                    "off",
                    "gso",
                    "off",
                    "gro",
                    "off",
                ],
                ["ip", "addr", "add", config["address"], "dev", intf],
                [
                    "ip",
                    "route",
                    "replace",
                    config["remote"],
                    "via",
                    config["gateway"],
                    "dev",
                    intf,
                ],
                [
                    "ip",
                    "neigh",
                    "replace",
                    config["gateway"],
                    "lladdr",
                    config["gateway_mac"],
                    "nud",
                    "permanent",
                    "dev",
                    intf,
                ],
            ]
            for command in commands:
                process = host.popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                stdout, stderr = communicate(process, timeout=3)
                if process.returncode != 0:
                    detail = (stderr or stdout).strip()
                    raise RuntimeError(f"{name}: {' '.join(command)}: {detail}")

    def _wait_for_switches(self, timeout=8):
        deadline = time.monotonic() + timeout
        pending = set(self.switches)
        while pending and time.monotonic() < deadline:
            for name in tuple(pending):
                switch = self.switches[name]
                if switch.process.poll() is not None:
                    raise RuntimeError(
                        f"{name} exited with status {switch.process.returncode}\n"
                        f"{switch.log_tail()}"
                    )
                try:
                    with socket.create_connection(
                        ("127.0.0.1", switch.grpc_port), timeout=0.1
                    ):
                        pending.remove(name)
                except OSError:
                    pass
            if pending:
                time.sleep(0.05)
        if pending:
            details = "\n".join(
                f"{name}:\n{self.switches[name].log_tail()}" for name in pending
            )
            raise RuntimeError(
                f"P4Runtime did not start on {sorted(pending)}\n{details}"
            )

    def program(self, controller, p4info, device_config):
        command = [
            str(controller),
            "--p4info",
            str(p4info),
            "--device-config",
            str(device_config),
        ]
        result = subprocess.run(
            command,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        if result.returncode != 0:
            output = "\n".join(part for part in (result.stdout, result.stderr) if part)
            raise RuntimeError(
                f"controller failed with status {result.returncode}\n{output}"
            )
        return result.stdout.strip()

    def stop(self):
        try:
            if self._started:
                self.net.stop()
        finally:
            self._started = False
            self._tempdir.cleanup()


def parse_args():
    parser = argparse.ArgumentParser(description="Run the BMv2 ECMP topology")
    parser.add_argument(
        "--controller", type=Path, default=ROOT / "build" / "ecmp-controller"
    )
    parser.add_argument(
        "--p4info", type=Path, default=ROOT / "build" / "ecmp.p4info.txtpb"
    )
    parser.add_argument(
        "--device-config", type=Path, default=ROOT / "build" / "ecmp.json"
    )
    return parser.parse_args()


def main():
    args = parse_args()
    setLogLevel("info")
    network = EcmpNetwork()
    try:
        network.start()
        summary = network.program(args.controller, args.p4info, args.device_config)
        if summary:
            info(summary + "\n")
        info("h1 -> s1 -> {s2, s3} -> s4 -> h2\n")
        CLI(network.net)
    finally:
        network.stop()


if __name__ == "__main__":
    main()
