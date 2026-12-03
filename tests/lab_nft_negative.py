"""Operator-only collision and atomic rollback probes in the existing victim namespace."""
import argparse
import json
import os
import subprocess
import uuid
from unittest.mock import patch

from lab_nft import IP, NFT, SOURCE, VICTIM, assigned, namespace_id, require
from phase2 import nft_action


def rejected_install(action, policy, expected_table):
    try:
        nft_action(action, policy)
    except subprocess.CalledProcessError as error:
        require("File exists" in error.stderr and expected_table in error.stderr,
                f"unexpected nft install failure: {error.stderr}")
        print(f"Install refused (exit {error.returncode}): {error.stderr.strip()}", flush=True)
    else:
        raise RuntimeError("nft unexpectedly accepted the conflicting batch")


def exercise(command, fd, victim_id):
    def nft(*args, batch=None):
        return subprocess.run([*command, *args], input=batch, check=True, timeout=5,
                              capture_output=True, text=True, pass_fds=(fd,)).stdout

    def ruleset():
        return json.loads(nft("-j", "-a", "list", "ruleset"))

    def owned_handle(table, marker):
        objects = json.loads(nft("-j", "-a", "list", "table", "inet", table))["nftables"]
        entries = [item["table"] for item in objects if item.get("table", {}).get("name") == table
                   and item["table"].get("family") == "inet"]
        require(len(entries) == 1 and any(
            all(item.get("chain", {}).get(key) == value
                for key, value in {"name": marker, "table": table, "family": "inet"}.items())
            for item in objects), f"probe cannot establish ownership of {table}")
        handle = entries[0].get("handle")
        require(type(handle) is int and handle > 0, f"cannot establish the handle for {table}")
        return handle

    def action():
        return {"id": str(uuid.uuid4()), "source_ip": "10.77.1.2", "namespace_identity": victim_id}

    collision, rollback = action(), action()
    collision_table = "sentinel_" + uuid.UUID(collision["id"]).hex
    rollback_table = "sentinel_" + uuid.UUID(rollback["id"]).hex
    foreign_marker = "owner_" + uuid.uuid4().hex
    policy = {"ssh_port": 42222, "block_seconds": 10}
    before = ruleset()
    require(not any(item.get("table", {}).get("name") in {collision_table, rollback_table}
                    for item in before["nftables"]), "probe table name already exists")
    print(f"Probe tables: collision={collision_table}, rollback={rollback_table}; "
          f"fixture marker={foreign_marker}", flush=True)
    handle = None
    try:
        # Exclusive creation keeps the inert fixture separate from any preexisting table.
        nft("-f", "-", batch=f"create table inet {collision_table}\n"
                            f"add chain inet {collision_table} {foreign_marker}\n")
        handle = owned_handle(collision_table, foreign_marker)
        fixture = ruleset()
        rejected_install(collision, policy, collision_table)
        require(ruleset() == fixture, "collision changed the victim ruleset")
        try:
            nft_action(collision, policy, recover=True)
        except ValueError as error:
            require(str(error) == "cannot establish ownership of the nftables table", str(error))
        else:
            raise RuntimeError("Sentinel recovery accepted a mismatched owner")
        require(ruleset() == fixture, "collision recovery changed the victim ruleset")
        print("Collision install and recovery refused; victim ruleset identical.", flush=True)

        real_run = subprocess.run

        def append_conflict(args, **kwargs):
            if args[-2:] == ["-f", "-"]:
                original = kwargs["input"]
                require(original.startswith(f"create table inet {rollback_table}\n")
                        and original.rstrip().endswith("tcp dport 42222 drop"),
                        "fault injection did not receive the complete Sentinel install batch")
                kwargs["input"] = original + f"create table inet {collision_table}\n"
            return real_run(args, **kwargs)

        try:
            with patch("phase2.subprocess.run", side_effect=append_conflict):
                rejected_install(rollback, policy, collision_table)
            require(ruleset() == fixture, "failed installation batch left a ruleset difference")
        finally:
            # If rollback ever regresses, only normal action ownership permits recovery.
            nft_action(rollback, policy, recover=True)
        require(ruleset() == fixture, "failed-action recovery changed the victim ruleset")
        print("Trailing exclusive-create conflict rejected; no partial policy remained.", flush=True)
    finally:
        if any(item.get("table", {}).get("name") == collision_table
               and item["table"].get("family") == "inet" for item in ruleset()["nftables"]):
            current = owned_handle(collision_table, foreign_marker)
            require(handle is None or current == handle,
                    "collision fixture changed identity; leave for operator inspection")
            nft("-f", "-", batch=f"delete table inet handle {current}\n")
        require(ruleset() == before, "victim ruleset differs from the original snapshot")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize-negative-nft", action="store_true",
                        help="confirm review and authorize changes only in the dedicated victim namespace")
    args = parser.parse_args()
    if not args.authorize_negative_nft or os.geteuid() != 0:
        parser.error("review the probe and run as root with --authorize-negative-nft")
    self_id = namespace_id("/proc/self/ns/net")
    init_id = namespace_id("/proc/1/ns/net")
    source_id = namespace_id(f"/run/netns/{SOURCE}")
    fd = os.open(f"/run/netns/{VICTIM}", os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        victim_id = [info.st_dev, info.st_ino]
        require(self_id == init_id and source_id != self_id
                and victim_id not in (self_id, source_id), "expected host and two distinct lab namespaces")
        require(assigned(SOURCE, "10.77.1.2") and assigned(VICTIM, "10.77.2.2"),
                "expected the dedicated lab addresses")
        command = ["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}", NFT]

        def safeguards():
            commands = [[NFT, "-j", "-a", "list", "ruleset"],
                        [IP, "netns", "exec", SOURCE, NFT, "-j", "-a", "list", "ruleset"]]
            for prefix in ([IP], [IP, "-n", SOURCE], [IP, "-n", VICTIM]):
                commands.extend([*prefix, family, "-j", "route", "show", "table", "all"]
                                for family in ("-4", "-6"))
            return [json.loads(subprocess.check_output(cmd, timeout=5)) for cmd in commands]

        before = safeguards()
        try:
            exercise(command, fd, victim_id)
        finally:
            require(safeguards() == before, "host/source ruleset or host/lab routes changed")
        print("Original victim, host and source rulesets and host/lab routes verified.", flush=True)
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
