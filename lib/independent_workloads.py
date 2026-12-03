"""Tool-driven, synthetic-data workload recipes for the independent study."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import stat
import subprocess
import tarfile
import time

from detection import CANARY
from forensic import digest

TOOL_PATH = "/usr/bin:/bin"
RECIPES = {
    "compile": ("make", "cc", "ar"),
    "extract": ("tar",),
    "synchronize": ("rsync",),
    "deb-extract": ("dpkg-deb",),
    "transcode": ("python3",),
    "audio-export": ("python3",),
    "editor-save": ("install", "mv"),
    "binary-maintenance": ("dd",),
    "replace-documents": ("dd",),
    "move-then-replace": ("mv", "dd"),
    "replace-binary": ("dd",),
    "two-container-writes": ("dd",),
    "replace-and-delete": ("dd", "unlink"),
    "canary-write": ("cp",),
}
AUDIO = """
import pathlib, sys, wave
with wave.open(sys.argv[1], "rb") as src:
    # Select the high byte of the left channel from each stereo 16-bit frame.
    mono = bytes(value ^ 128 for value in src.readframes(src.getnframes())[1::4])
if sys.argv[3] == "transcode":
    with wave.open(sys.argv[2], "wb") as dst:
        dst.setparams((1, 1, 12000, 0, "NONE", "not compressed"))
        dst.writeframes(mono[::2])
else:
    pathlib.Path(sys.argv[2]).write_bytes(mono)
"""


def tool_versions():
    tools = sorted({tool for group in RECIPES.values() for tool in group})
    results = {}
    for name in tools:
        if binary := shutil.which(name, path=TOOL_PATH):
            result = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=5,
                                    env={"PATH": TOOL_PATH, "LC_ALL": "C"})
            output = (result.stdout or result.stderr).splitlines()
            results[name] = output[0] if output else f"version query exited {result.returncode}"
        else:
            results[name] = None
    return results


def validate_lab(root):
    lab = root.parent
    if (root.name != "watched" or not lab.name.startswith("sentinel-benchmark-")
            or root.resolve() != root or lab.resolve() != lab):
        raise ValueError("workload requires a disposable benchmark root")
    info = lab.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("workload lab must be private and owned by the caller")
    for path in lab.rglob("*"):
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            raise ValueError(f"non-private fixture entry: {path.relative_to(lab)}")


class IndependentWorkload:
    def __init__(self, root, seed, scenario, output):
        self.root = root
        self.lab = root.parent
        self.output = output
        self.name = scenario["workload"]
        self.rng = random.Random(seed)
        self.count = scenario["files"]
        self.delay = scenario["profile"]["delay"]
        if not 1 <= self.count <= 32 or not 0 <= self.delay <= 1:
            raise ValueError("independent workload parameters are outside the lab bounds")
        self.expected = Counter()
        self.commands = []
        self.steps = []
        self.tools = {name: shutil.which(name, path=TOOL_PATH) for name in RECIPES[self.name]}
        self.missing = [tool for tool, path in self.tools.items() if not path]
        if self.missing:
            return
        validate_lab(root)
        self.inputs = self.lab / "inputs"
        self.private = self.lab / "private"
        for path in (root, self.inputs, self.private):
            path.mkdir(mode=0o700)
        (root / CANARY).write_bytes(self.rng.randbytes(64))
        self.env = {"PATH": TOOL_PATH, "LC_ALL": "C", "HOME": str(self.private),
                    "TMPDIR": str(self.private), "SOURCE_DATE_EPOCH": "1700000000"}
        self.populate()
        validate_lab(root)
        self.dataset_hash = digest({
            str(path.relative_to(self.lab)): hashlib.sha256(path.read_bytes()).hexdigest()
            for root_dir in (self.root, self.inputs) for path in sorted(root_dir.rglob("*")) if path.is_file()
        })
        metadata = {"recipe": self.name, "seed": seed, "dataset_sha256": self.dataset_hash,
                    "environment": self.env, "planned_argv": self.steps}
        (self.output / "fixture.json").write_text(json.dumps(metadata, indent=2) + "\n")

    def mark(self, path, operation="write"):
        self.expected[str(path.relative_to(self.root)), operation] += 1

    def add(self, command, *args):
        self.steps.append([self.tools[command], *map(str, args)])

    def populate(self):
        name = self.name
        if name == "compile":
            sources = [f"unit-{index}.c" for index in range(self.count)]
            for index, source in enumerate(sources):
                value = self.rng.randrange(20_000)
                (self.root / source).write_text(f"int unit_{index}(int x) {{ return x + {value}; }}\n")
            (self.root / "Makefile").write_text(
                "objects = " + " ".join(source.replace(".c", ".o") for source in sources) +
                "\nall: fixture.a\nfixture.a: $(objects)\n\tar rcs $@ $^\n%.o: %.c\n\tcc -O2 -c $< -o $@\n")
            self.add("make", "-rR", "-j1", "all")
            for source in sources:
                self.mark(self.root / source.replace(".c", ".o"))
            self.mark(self.root / "fixture.a", "write_or_rename")
            return
        if name == "canary-write":
            incoming = self.inputs / "canary.bin"
            incoming.write_bytes(self.rng.randbytes(64))
            self.add("cp", "--", incoming, self.root / CANARY)
            self.mark(self.root / CANARY)
            return
        payload = self.root / "payload"
        payload.mkdir()
        incoming = self.inputs / "payload"
        incoming.mkdir()
        if name in {"transcode", "audio-export"}:
            self.populate_audio(payload)
            return
        if name in {"extract", "synchronize", "deb-extract", "editor-save"}:
            for index in range(self.count):
                filename = f"document-{index:02}.txt"
                src, dest = incoming / filename, payload / filename
                src.write_text(f"Generated documentation {self.rng.randrange(1_000_000)}\n" * 80)
                dest.write_text("Previously published content\n" * 80)
                if name == "editor-save":
                    scratch = payload / f"buffer-{index:02}.draft"
                    self.add("install", "-m", "0600", "--", src, scratch)
                    self.add("mv", "-T", "--", scratch, dest)
                    self.mark(scratch)
                    self.mark(scratch, "rename")
                    self.mark(dest, "rename")
                else:
                    self.mark(dest, "rename" if name == "synchronize" else "write")
            if name == "extract":
                archive = self.inputs / "documents.tar"
                with tarfile.open(archive, "w") as stream:
                    for path in sorted(incoming.iterdir()):
                        member = stream.gettarinfo(str(path), arcname="payload/" + path.name)
                        member.mtime = member.uid = member.gid = 0
                        member.mode = 0o600
                        member.uname = member.gname = ""
                        with path.open("rb") as source:
                            stream.addfile(member, source)
                self.add("tar", "--no-same-owner", "--no-same-permissions", "-xf", archive)
            elif name == "synchronize":
                self.add("rsync", "-a", "--ignore-times", "--", str(incoming) + "/", str(payload) + "/")
            elif name == "deb-extract":
                control = self.inputs / "DEBIAN"
                control.mkdir()
                (control / "control").write_text(
                    "Package: sentinel-fixture\nVersion: 1.0\nArchitecture: all\n"
                    "Maintainer: Lab Fixture <lab@example.invalid>\nDescription: Disposable files only\n")
                deb = self.private / "fixture.deb"
                self.add("dpkg-deb", "-Zgzip", "--build", self.inputs, deb)
                self.add("dpkg-deb", "--extract", deb, self.root)
            return
        self.populate_replacements(payload, incoming)

    def populate_audio(self, payload):
        import wave
        from benchmark import wave_bytes

        converter = self.inputs / "convert.py"
        converter.write_text(AUDIO)
        for index in range(self.count):
            src = self.inputs / f"track-{index:02}.wav"
            dest = payload / f"track-{index:02}.wav"
            frames = self.rng.randrange(4096, 8192) * 2
            with wave.open(str(src), "wb") as audio:
                audio.setparams((2, 2, 24000, 0, "NONE", "not compressed"))
                audio.writeframes(self.rng.randbytes(frames * 4))
            size = frames // 2 + 44 if self.name == "transcode" else frames
            dest.write_bytes(wave_bytes(self.rng, size))
            self.add("python3", "-I", converter, src, dest, self.name)
            self.mark(dest)

    def populate_replacements(self, payload, incoming):
        from benchmark import wave_bytes

        for index in range(self.count):
            size = 4096 * self.rng.randint(2, 5)
            suffix = "wav" if self.name == "two-container-writes" else "cache"
            dest = payload / f"item-{index:02}.{suffix}"
            src = incoming / f"extent-{index:02}.bin"
            if suffix == "wav":
                baseline = wave_bytes(self.rng, size)
            elif self.name in {"replace-binary", "binary-maintenance"}:
                baseline = self.rng.randbytes(size)
            else:
                text = f"Lab fixture record {self.rng.randrange(500_000)}\n".encode()
                baseline = (text * (size // len(text) + 1))[:size]
            dest.write_bytes(baseline)
            src.write_bytes(self.rng.randbytes(size))
            if self.name == "move-then-replace":
                moved = dest.with_suffix(".moved")
                self.add("mv", "-T", "--", dest, moved)
                self.mark(dest, "rename")
                self.mark(moved, "rename")
                dest = moved
            self.add("dd", f"if={src}", f"of={dest}", "bs=4096", "conv=notrunc", "status=none")
            self.mark(dest)
            if self.name == "replace-and-delete":
                self.add("unlink", "--", dest)
                self.mark(dest, "delete")

    def run(self):
        for argv in self.steps:
            validate_lab(self.root)
            record = {"argv": argv, "cwd": str(self.root)}
            self.commands.append(record)
            started = time.monotonic_ns()
            try:
                result = subprocess.run(argv, cwd=self.root, env=self.env, capture_output=True,
                                        text=True, errors="replace", timeout=20)
                record.update(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr)
                result.check_returncode()
            except subprocess.TimeoutExpired:
                record["timeout"] = True
                raise
            finally:
                record["elapsed_ns"] = time.monotonic_ns() - started
                (self.output / "commands.json").write_text(json.dumps(self.commands, indent=2) + "\n")
            if self.delay:
                time.sleep(self.delay)
        validate_lab(self.root)
        return self.expected
