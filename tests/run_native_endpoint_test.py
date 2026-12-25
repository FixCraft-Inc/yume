#!/usr/bin/env python3
"""Exercise the native endpoint with real setup-kit credentials and sockets."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import re
import sys
import tempfile


# CTest stops the whole run at 120 s. A sanitizer build needs over 30 s of it.
TEST_TIMEOUT_SECONDS = 100


def max_queued_bytes(root: Path) -> int:
    """The parser's budget bound, kMaxQueuedBytes in the configuration header."""
    source = (root / "src/config/v1/config.hpp").read_text(encoding="utf-8")
    match = re.search(r"kMaxQueuedBytes\s*=\s*([0-9U *]+);", source)
    if match is None:
        raise ValueError("kMaxQueuedBytes was not found in config.hpp")
    maximum = 1
    for factor in match[1].replace("U", "").split("*"):
        maximum *= int(factor)
    return maximum


def prepare_cluster_reload(kit: Path, setup_program: Path,
                           environment: dict[str, str]) -> None:
    """Signed snapshots: B is replaced by C, whose first dial needs DNS."""
    root = kit / "reload-cluster"
    root.mkdir(mode=0o700, parents=True)
    operator = root / "operator"

    def setup(*arguments: str | Path) -> None:
        result = subprocess.run(
            [str(setup_program), *(str(argument) for argument in arguments)],
            env=environment, capture_output=True, text=True, timeout=75,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"cluster reload fixture {arguments[0]} failed: {result.stderr.strip()}")

    for name, host in (("node-a", "127.0.0.1"), ("node-b", "127.0.0.1"),
                       ("node-c", "localhost")):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        setup("init", "--host", host, "--port", str(port), "--output", root / name)
        path = root / name / "server/yumed.json"
        config = json.loads(path.read_text(encoding="utf-8"))
        config["endpoint"]["listen_addresses"] = ["127.0.0.1"]
        path.write_text(json.dumps(config), encoding="utf-8")
    setup("cluster-init", "--output", operator)
    for name in ("node-a", "node-b"):
        setup("cluster-add", "--cluster", operator, "--server", root / name / "server",
              "--name", name, "--host", "127.0.0.1")

    def snapshot(name: str) -> None:
        setup("cluster-sign", "--cluster", operator, "--days", "2")
        shutil.copytree(root / "node-a/server/credentials/cluster", root / name)

    snapshot("initial")
    setup("cluster-remove", "--cluster", operator, "--name", "node-b")
    setup("cluster-add", "--cluster", operator, "--server", root / "node-c/server",
          "--name", "node-c", "--host", "localhost")
    snapshot("unusable")
    setup("cluster-remove", "--cluster", operator, "--name", "node-c")
    setup("cluster-add", "--cluster", operator, "--server", root / "node-c/server",
          "--name", "node-c", "--host", "localhost", "--address", "127.0.0.1")
    snapshot("repaired")


def run(binary: Path, setup_program: Path, openssl: Path,
        cluster_reload_only: bool = False) -> None:
    binary = binary.resolve(strict=True)
    openssl = openssl.resolve(strict=True)
    if not binary.is_file() or not openssl.is_file():
        raise ValueError("test binary and OpenSSL must be regular files")
    setup_program = setup_program.resolve(strict=True)
    environment = os.environ.copy()
    root = Path(__file__).resolve().parents[1]
    # Route fixtures reach one loopback destination only.
    loopback = {"public": False, "networks": ["127.0.0.1/32"]}
    with tempfile.TemporaryDirectory(prefix="yume-native-endpoint-") as temporary:
        kit = Path(temporary) / "kit"
        if cluster_reload_only:
            prepare_cluster_reload(kit, setup_program, environment)
            result = subprocess.run([str(binary), str(kit), "--cluster-reload-only"],
                                    env=environment, timeout=TEST_TIMEOUT_SECONDS, check=False)
            if result.returncode:
                raise RuntimeError(
                    f"cluster reload test failed with exit {result.returncode}")
            return
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        # Closing the reservation is unavoidable before the native listener
        # binds; a competing bind fails this test instead of selecting a peer.
        setup = subprocess.run(
            [str(setup_program), "init",
             "--host", "localhost", "--port", str(port), "--output", str(kit)],
            env=environment, capture_output=True, text=True, timeout=75, check=False,
        )
        if setup.returncode:
            raise RuntimeError("native test credential provisioning failed: " + setup.stderr.strip())
        # A second identity lets the reload test remove the first one, since the
        # traffic store may not become empty.
        second = subprocess.run(
            [str(setup_program), "add-client",
             "--server", str(kit / "server"), "--host", "localhost",
             "--output", str(kit / "second-client"), "--client-name", "second"],
            env=environment, capture_output=True, text=True, timeout=75, check=False,
        )
        if second.returncode:
            raise RuntimeError("second client provisioning failed: " + second.stderr.strip())
        for relative in ("server/yumed.json", "client/yume.json"):
            path = kit / relative
            config = json.loads(path.read_text(encoding="utf-8"))
            config["services"] = [
                {"name": name, "kind": "stream", "max_concurrent_streams": 8}
                for name in ("echo", "denied")
            ]
            config["adapters"] = []
            if config["role"] == "server":
                config["endpoint"]["listen_addresses"] = ["127.0.0.1"]
            path.write_text(json.dumps(config), encoding="utf-8")
            if config["role"] == "server":
                direct = dict(config, adapters=[
                    {"kind": "direct_tcp", "service": name, "destinations": loopback}
                    for name in ("echo", "denied")
                ])
                path.with_name("direct-tcp.json").write_text(json.dumps(direct), encoding="utf-8")
                listeners = dict(config, endpoint=dict(
                    config["endpoint"], listen_addresses=["127.0.0.1", "127.0.0.2"]))
                path.with_name("two-listeners.json").write_text(json.dumps(listeners), encoding="utf-8")
                single = dict(config, credentials=dict(config["credentials"], authorized_keys={
                    "file": "credentials/authorized-single.json"
                }))
                path.with_name("single-session.json").write_text(json.dumps(single), encoding="utf-8")
                # 8 Mbit/s: one byte per microsecond of stream payload.
                paced = dict(config, limits=dict(config["limits"], max_egress_mbps=8))
                path.with_name("paced.json").write_text(json.dumps(paced), encoding="utf-8")
            packets = dict(config, services=[
                dict(service, kind="packet") for service in config["services"]
            ], adapters=([
                {"kind": "direct_udp", "service": name, "destinations": loopback}
                for name in ("echo", "denied")
            ] if config["role"] == "server" else []))
            if config["role"] == "server":
                packets["credentials"] = dict(config["credentials"], authorized_keys={
                    "file": "credentials/authorized-packets.json"
                })
            packet_name = "direct-udp.json" if config["role"] == "server" else "routes-udp.json"
            path.with_name(packet_name).write_text(json.dumps(packets), encoding="utf-8")
            if config["role"] == "server":
                # Packet services without adapters, so a test handler can hold
                # each authorized OPEN before it accepts the stream.
                held = dict(packets, adapters=[])
                path.with_name("packet-services.json").write_text(json.dumps(held), encoding="utf-8")
            if config["role"] == "server":
                unsupported = dict(packets, adapters=[
                    {"kind": "packet", "service": "echo", "interface_name": "ytptest0", "mtu": 1400,
                     "network": {"addresses": ["10.71.0.1/32"], "routes": ["10.71.0.2/32"],
                                 "local_networks": ["10.71.0.1/32"], "peer_networks": ["10.71.0.2/32"],
                                 "dns": {"servers": [], "domains": []}}}
                ])
            else:
                unsupported = dict(config, adapters=[
                    {"kind": "socks5", "service": "echo", "listen_address": "127.0.0.1", "listen_port": 1080}
                ])
            path.with_name("unsupported-adapter.json").write_text(json.dumps(unsupported), encoding="utf-8")
            if config["role"] == "client":
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as socks_reservation:
                    socks_reservation.bind(("127.0.0.1", 0))
                    unsupported["adapters"][0]["listen_port"] = socks_reservation.getsockname()[1]
                unsupported["endpoint"] = dict(config["endpoint"], connect_address="127.0.0.1")
                # A UNIX forward needs no port reservation: the kit directory is private.
                unsupported["adapters"].append({
                    "kind": "forward", "service": "echo",
                    "listen_path": str(path.with_name("forward.sock")),
                    "destination": {"host": "127.0.0.1", "port": 2222}})
                path.with_name("runtime-client.json").write_text(json.dumps(unsupported), encoding="utf-8")
            if config["role"] == "server":
                config["limits"]["max_queued_bytes"] = max_queued_bytes(root) + 1
                variant = path.with_name("invalid-queue.json")
            else:
                config["services"][1] = {"name": "echo", "kind": "packet",
                                          "max_concurrent_streams": 8}
                variant = path.with_name("dual-kind.json")
            variant.write_text(json.dumps(config), encoding="utf-8")
        authorization = kit / "server/credentials/authorized-keys.json"
        store = json.loads(authorization.read_text(encoding="utf-8"))
        for entry in store["keys"]:
            entry["capabilities"] = [{"service": "echo", "kind": "stream"}]
        authorization.write_text(json.dumps(store), encoding="utf-8")
        single = json.loads(json.dumps(store))
        for entry in single["keys"]:
            entry["max_sessions"] = 1
        authorization.with_name("authorized-single.json").write_text(json.dumps(single), encoding="utf-8")
        for entry in store["keys"]:
            entry["capabilities"] = [{"service": "echo", "kind": "packet"}]
        authorization.with_name("authorized-packets.json").write_text(json.dumps(store), encoding="utf-8")
        prepare_cluster_reload(kit, setup_program, environment)
        result = subprocess.run([str(binary), str(kit)], env=environment,
                                timeout=TEST_TIMEOUT_SECONDS, check=False)
        if result.returncode:
            raise RuntimeError(f"native endpoint test failed with exit {result.returncode}")


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--setup", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--cluster-reload-only", action="store_true",
                        help="run only the signed cluster reload rollback regression")
    args = parser.parse_args()
    try:
        run(args.binary, args.setup, args.openssl, args.cluster_reload_only)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"native endpoint gate: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
