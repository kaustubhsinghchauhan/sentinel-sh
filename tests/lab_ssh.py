"""Dedicated OpenSSH configuration and a single host-key handshake in the existing victim namespace."""
import argparse
from pathlib import Path
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config-only", action="store_true")
    parser.add_argument("--port", type=int, default=42222)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be unprivileged")
    with tempfile.TemporaryDirectory(prefix="sentinel-sshd-") as folder:
        directory = Path(folder)
        key = directory / "host_key"
        cfg = directory / "sshd_config"
        log = directory / "sshd.log"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        cfg.write_text(f"""ListenAddress 127.0.0.1
Port {args.port}
HostKey {key}
PidFile {directory / "sshd.pid"}
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
DisableForwarding yes
LogLevel VERBOSE
""")
        subprocess.run(["/usr/sbin/sshd", "-t", "-f", str(cfg)], check=True)
        print("Dedicated sshd configuration validated", flush=True)
        if args.config_only:
            return
        namespace = ["/usr/sbin/ip", "netns", "exec", "sentinel-victim"]
        subprocess.run([*namespace, "true"], check=True)
        with subprocess.Popen([*namespace, "/usr/sbin/sshd", "-D", "-f", str(cfg),
                               "-E", str(log)]) as server:
            try:
                deadline = time.monotonic() + 5
                while not log.exists() or "Server listening" not in log.read_text():
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("dedicated sshd did not establish its listener")
                    time.sleep(0.05)
                subprocess.run([*namespace, "ssh-keyscan", "-T", "2", "-t", "ed25519",
                                "-p", str(args.port), "127.0.0.1"],
                               check=True, timeout=5, capture_output=True)
                print("Single dedicated SSH handshake verified")
            finally:
                server.terminate()
                server.wait(timeout=5)


if __name__ == "__main__":
    main()
