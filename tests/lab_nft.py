"""Review before running with sudo. Probes only the two existing lab namespaces."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from phase2 import nft_action

SOURCE = "sentinel-attacker"
VICTIM = "sentinel-victim"
PORT, CONTROL = 42222, 42223
SECONDS = 10
IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"

LISTEN = """
import select, socket, sys
listeners = []
for port in sys.argv[3:]:
    server = socket.socket()
    server.bind((sys.argv[1], int(port)))
    server.listen()
    listeners.append(server)
print("ready", flush=True)
while True:
    for server in select.select(listeners, [], [])[0]:
        with server.accept()[0] as connection:
            connection.sendall(sys.argv[2].encode())
"""

PROBE = """
import socket, sys
source, target, port, token = sys.argv[1:]
try:
    connection = socket.create_connection((target, int(port)), timeout=1,
                                          source_address=(source, 0))
except TimeoutError:
    print("lab connect timed out")
    sys.exit(42)
with connection:
    with connection.makefile("rb") as stream:
        if stream.read(len(token)) != token.encode():
            sys.exit("unexpected lab endpoint")
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def namespace_id(path):
    info = Path(path).stat()
    return [info.st_dev, info.st_ino]


def in_namespace(namespace, *args):
    return [IP, "netns", "exec", namespace, *args]


def assigned(namespace, address):
    output = subprocess.check_output([IP, "-j", "-n", namespace, "address", "show"], timeout=5)
    return any(info.get("local") == address for link in json.loads(output) if link["ifname"] != "lo"
               for info in link["addr_info"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--victim", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--execute", action="store_true", help="confirm review of this script and both lab IPs")
    args = parser.parse_args()
    if not args.execute or os.geteuid() != 0:
        parser.error("review the script and lab IPs, then use sudo with --execute")
    for address in (args.source, args.victim):
        if not address.is_private or any((address.is_loopback, address.is_unspecified,
                                          address.is_link_local, address.is_reserved, address.is_multicast)):
            parser.error("use non-loopback private IPv4 addresses from the lab")
    source, victim = str(args.source), str(args.victim)
    host_ids = [namespace_id("/proc/1/ns/net"), namespace_id("/proc/self/ns/net")]
    source_id = namespace_id(f"/run/netns/{SOURCE}")
    victim_id = namespace_id(f"/run/netns/{VICTIM}")
    require(source_id != victim_id and source_id not in host_ids and victim_id not in host_ids,
            "expected two distinct isolated namespaces")
    require(source != victim and assigned(SOURCE, source) and assigned(VICTIM, victim),
            "expected distinct addresses assigned to the two lab namespaces")

    action_id = uuid.uuid4()
    table = f"sentinel_{action_id.hex}"
    token = action_id.hex
    action = {"id": str(action_id), "source_ip": source, "namespace_identity": victim_id}
    policy = {"ssh_port": PORT, "block_seconds": SECONDS}
    nft = in_namespace(VICTIM, NFT)

    def probe(namespace, address, port, expected=0):
        result = subprocess.run(in_namespace(namespace, sys.executable, "-I", "-c", PROBE,
                                             address, victim, str(port), token), timeout=4,
                                capture_output=True, text=True)
        require(result.returncode == expected
                and (expected == 0 or result.stdout.strip() == "lab connect timed out"),
                f"{namespace} {address} → {victim}:{port}: expected {expected}, got {result.returncode} "
                f"{result.stderr.strip()}")

    def table_present():
        tables = json.loads(subprocess.check_output([*nft, "-j", "list", "tables"], timeout=5))
        return any(item.get("table", {}).get("name") == table
                   and item["table"]["family"] == "inet" for item in tables["nftables"])

    def element_present():
        output = subprocess.check_output([*nft, "list", "set", "inet", table, "blocked"],
                                         text=True, timeout=5)
        return source in output

    listener = in_namespace(VICTIM, sys.executable, "-I", "-c", LISTEN, victim, token, str(PORT), str(CONTROL))
    with subprocess.Popen(listener, stdout=subprocess.PIPE) as server:
        try:
            require(select.select([server.stdout], [], [], 5)[0] and server.stdout.readline() == b"ready\n",
                    "temporary lab listeners failed to start")
            probe(SOURCE, source, PORT)
            probe(SOURCE, source, CONTROL)
            probe(VICTIM, victim, PORT)
            require(not table_present(), f"temporary table already exists: {table}")
            print(f"Baseline passed. Testing {table} for {SECONDS}s.", flush=True)
            try:
                nft_action(action, policy)
                installed = time.monotonic()
                require(element_present(), "source element was not installed")
                probe(SOURCE, source, PORT, expected=42)
                probe(SOURCE, source, CONTROL)
                probe(VICTIM, victim, PORT)
                probe(SOURCE, source, PORT, expected=42)
                print("Target timed out while both controls stayed reachable.", flush=True)
                time.sleep(max(0, installed + SECONDS + 0.5 - time.monotonic()))
                require(table_present(), "table disappeared before expiry was checked")
                require(not element_present(), "source element is still present after its timeout")
                probe(SOURCE, source, PORT)
                print("Target connectivity restored by kernel expiry.", flush=True)
            finally:
                nft_action(action, policy, recover=True)
                require(not table_present(), f"temporary table still present: {table}")
            probe(SOURCE, source, PORT)
            probe(SOURCE, source, CONTROL)
            probe(VICTIM, victim, PORT)
            print("Cleanup verified; target and controls reachable.")
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)


if __name__ == "__main__":
    main()
