# Install Sentinel-Sh on Ubuntu

Install from a reviewed Git revision in a disposable VM. Sentinel runs in
place, with its launcher, Python modules, tests and benchmark manifests in
the same checkout. There is no Python package installation, service registration,
system configuration change or global executable to install.

## Dependencies

| Use | Ubuntu packages and requirements |
| --- | --- |
| Obtain the source | `git`, plus access to a trusted clone URL. Git is also used for optional benchmark version metadata. |
| Launcher and offline commands | `bash` at `/bin/bash`, `coreutils` for `/usr/bin/dirname`, and system `python3` at `/usr/bin/python3`. The Python standard-library code requires at least 3.10. See the platform results below for tested versions. |
| Live observation | `inotify-tools` with `inotifywait` supporting `-P`, `--no-newline` and NUL-formatted records. Live files and state must be accessible to the invoking UID. |
| Ordinary tests | `shellcheck`, `bats`, and `tar`, in addition to live observation dependencies. The process integration also needs usable Linux pidfds, Python pidfd APIs and procfs. |
| Audit attribution and VM-only process response trial | `auditd`, a trusted system audit log, and operator approval for scoped audit rules in the lab VM. Explicit pidfd stop/recover of a same-UID registered synthetic worker does not require auditd or root. |
| VM-only network checks | `iproute2`, `nftables`, `util-linux` for `nsenter`, and `openssh-client` and `openssh-server` for the OpenSSH probes. The SSH log parser itself reads a file. |
| Optional benchmark recipes | `make`, `gcc`, `binutils`, `tar`, `rsync`, `dpkg`, `coreutils`, and Python, depending on the recipe. Optional environment and network metadata use `git`, `dpkg-query`, and `ip`. |

Use Ubuntu archive packages for your VM release. An administrator may run the
following commands if the packages are absent. Run Sentinel and all ordinary
tests as the regular lab user.

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends git bash coreutils python3 inotify-tools
```

Install `shellcheck bats tar` with the same command only if you need the developer
suite. Repeating an APT install with the same package set is safe. The checkout
revision is pinned. Ubuntu's security updates determine the package versions
unless the operator provides a package snapshot.

## Clean checkout

Set `SENTINEL_REVISION` to the full commit ID approved for your lab. If the
candidate revision is unavailable on the public remote, substitute the
reviewed local checkout path for the clone URL.

```sh
(
    set -eu
    umask 077
    revision=${SENTINEL_REVISION:?set the approved full commit ID}
    install_dir="$HOME/sentinel-sh-lab"
    if [ ! -e "$install_dir" ] && [ ! -L "$install_dir" ]; then
        git clone --no-checkout https://github.com/kaustubhsinghchauhan/sentinel-sh.git "$install_dir"
        git -C "$install_dir" checkout --detach "$revision"
    fi
    test -d "$install_dir/.git"
    test "$(git -C "$install_dir" rev-parse HEAD)" = "$revision"
    test -z "$(git -C "$install_dir" status --porcelain)"
    cd "$install_dir"
    /bin/bash --version
    /usr/bin/python3 --version
    ./sentinel doctor --check
)
```

The procedure can be rerun against the same clean checkout. For a different
revision, use a different checkout directory. Record `git rev-parse HEAD`,
`uname -m`, `uname -r`, and
`dpkg-query -W git bash coreutils python3 inotify-tools` with validation results.

`doctor --check` exits nonzero when the watcher executable is missing or its
help probe fails. It checks option availability and attempts to open a pidfd
for its own process without sending signals. Its JSON also reports optional
tools and namespace handles. A successful preflight does not test kernel
event delivery, auditd attribution, namespace isolation, or root permissions.

For a smoke test on an installed checkout, run the preflight again and
`/usr/bin/python3 tests/integration.py`. The test initializes a fresh synthetic
root, starts an observe watcher, verifies evidence and replays an incident.
For manual operation, follow the [operations guide](OPERATIONS.md).

## Platform status

- **Ubuntu 26.04 ARM64 (AArch64)** passed the exact-commit local clean checkout,
  dependency preflight and ordinary tests with Bash 5.3.9 and Python 3.14.4.
  Privileged VM results and their evidence status are listed separately in the
  [release checklist](RELEASE_CHECKLIST.md).
- **Ubuntu 24.04 x86-64 and ARM64** both passed dependency installation and
  ordinary tests on `6f0f473` in [GitHub Actions run 47184112017](https://github.com/kaustubhsinghchauhan/sentinel-sh/actions/runs/47184112017).
- Other releases, architectures, non-Linux hosts, and environments where
  procfs, inotify, or pidfds are restricted have no Phase 4.4 validation.

## Rollback and uninstall

Stop the watcher and reconcile any pending containment actions using the same
trusted checkout and configuration. Preserve configuration, baseline, ledger,
and historical bench results outside the checkout. Move the retired checkout
to a private archive or remove only that checkout after verifying backups.
A previous reviewed revision can run from a separate checkout with new state.
Use the earlier state only if its configuration and detector match the saved
baseline and ledger.

Leave shared Ubuntu packages and services in place. Review lab-owned audit or
namespace resources separately using the
[emergency rollback procedure](OPERATIONS.md#troubleshooting-and-emergency-rollback).
