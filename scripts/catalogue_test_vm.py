"""One registered catalogue acceptance on the designated GCP TEST machine."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import seo_test_pack as pack
from test_installer_update_receiver import _host_matches


STATE = Path("/var/lib/jsm-catalogue-test-once")
DOCKER = ("/usr/bin/docker", "--host=unix:///var/run/docker.sock")
NAME = "jsm-catalogue-once-" + pack.PACK_SHA256[:20]
USED = "consumed-" + pack.PACK_SHA256
BLOCKED = {"version": 1, "status": "BLOCKED"}


class Refused(ValueError):
    pass


def require(ok):
    if not ok:
        raise Refused()


def header(line, now):
    require(0 < len(line) <= 256 and line.endswith(b"\n"))
    data = json.loads(line)
    require(type(data) is dict and set(data) == {"version", "run_id", "control_sha", "expires_at"}
            and pack.canonical(data) + b"\n" == line)
    require(type(data["version"]) is int and data["version"] == 1
            and type(data["run_id"]) is str and re.fullmatch("[1-9][0-9]{0,14}", data["run_id"])
            and type(data["control_sha"]) is str and re.fullmatch("[a-f0-9]{40}", data["control_sha"])
            and type(data["expires_at"]) is int and now < data["expires_at"] <= now + 900)
    return data


def registered_file(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o022 and 0 < info.st_size <= limit)
        raw = stream.read(limit + 1)
        require(len(raw) == info.st_size)
        return raw


def record_once(directory, name, value):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write(pack.canonical(value) + b"\n")
        stream.flush()
        os.fsync(fd)
    os.fsync(directory)


def docker(argv, *, raw=None, timeout=8):
    return subprocess.run(argv, input=raw if raw is not None else b"", stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                          env={"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": "/nonexistent"})


def no_container():
    result = docker((*DOCKER, "container", "ls", "--all", "--quiet", "--no-trunc",
                     "--filter", "name=^/" + NAME + "$"))
    require(result.returncode == 0 and result.stdout == b"")


def image_arguments(raw, manifest):
    descriptor_args = pack.receiver_arguments(raw, oci_manifest=manifest)
    for identity in (pack.IMAGE_ID, pack.IMAGE_MANIFEST):
        result = docker((*DOCKER, "image", "inspect", "--format", "{{.Id}}", identity))
        if result.returncode == 0 and result.stdout == identity.encode("ascii") + b"\n":
            return pack.receiver_arguments(raw) if identity == pack.IMAGE_ID else descriptor_args
    raise Refused()


def execute(directory, data, raw, *, now=time.time):
    # Fixed files provisioned by the TEST operator with the reviewed program.
    # The dedicated forced-command credential is scoped to that same operation.
    binding = json.loads(registered_file(directory, "registration.json", 384))
    require(type(binding) is dict and set(binding) == {"control_sha", "expires_at", "pack_sha256"}
            and binding["control_sha"] == data["control_sha"] and binding["pack_sha256"] == pack.PACK_SHA256
            and type(binding["expires_at"]) is int and data["expires_at"] <= binding["expires_at"])
    manifest = registered_file(directory, "oci-manifest.json", 4096)
    args = list(image_arguments(raw, manifest))
    options = args.index("run") + 1
    args[options:options] = ["--name", NAME]
    no_container()
    require(now() < data["expires_at"])
    # This package can be consumed only once across runs, parallel calls and reboots.
    record_once(directory, USED, data)
    result = docker(args, raw=raw, timeout=pack.LEASE_SECONDS + 20)
    require(result.returncode == 0 and result.stdout == pack.canonical(pack.PASS) + b"\n")
    no_container()
    receipt = dict(pack.PASS, run_id=data["run_id"], control_sha=data["control_sha"],
                   pack_sha256=pack.PACK_SHA256, container_removed=True)
    record_once(directory, "receipt-" + pack.PACK_SHA256, receipt)
    return receipt


def main():
    try:
        require(len(sys.argv) == 1 and _host_matches())
        directory = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            info = os.fstat(directory)
            require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
            data = header(sys.stdin.buffer.readline(257), int(time.time()))
            raw = sys.stdin.buffer.read(pack.MAX_PACK_BYTES + 1)
            receipt = execute(directory, data, raw)
        finally:
            os.close(directory)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        receipt = BLOCKED
    sys.stdout.buffer.write(pack.canonical(receipt) + b"\n")
    return int(receipt["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
