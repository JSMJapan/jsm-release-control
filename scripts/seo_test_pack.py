"""Offline receiver component for the isolated catalogue Apache acceptance pack.

No host transport, installation or signing. Only an admitted operator can supply
this profile to a disposable local Docker engine on the designated TEST host.
"""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile


# Candidate pair for private integration CI. Remote TEST approval, exact
# artifact provenance and a machine-bound receiver are independently required.
PACK_SHA256 = "ef544c728dd7c20366564533d508292ff5199461240774edb2cfdcad01d9f8ea"
IMAGE_ID = "sha256:7f6c54fc319de067d33e0825b2f6361f65e3a922a317873fc081bae9e655ebba"
IMAGE_MANIFEST = "sha256:3fc0ffb876c2b162577a4d1ec1e432e6e00e2ab8370fdb211bc69364206a8228"

ROLES = frozenset(("acceptance", "baseline", "candidate", "fixture", "pages"))
MAX_PACK_BYTES = 2 * 1024 * 1024
LEASE_SECONDS = 120
PASS = {"version": 1, "status": "PASS", "configtest": True,
        "roots": 12, "boundaries": 8, "rollback": True}


class Refused(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def admit_pack(raw, expected_digest):
    if not isinstance(expected_digest, str) or not re.fullmatch("[0-9a-f]{64}", expected_digest):
        raise Refused("PACK_PIN_REQUIRED")
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_PACK_BYTES:
        raise Refused("PACK_SIZE_REFUSED")
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise Refused("PACK_DIGEST_REFUSED")
    try:
        pack = json.loads(raw)
        if (type(pack) is not dict or set(pack) != {"version", "files"}
                or type(pack["version"]) is not int or pack["version"] != 1
                or type(pack["files"]) is not dict or set(pack["files"]) != ROLES
                or canonical(pack) != raw):
            raise Refused("PACK_SCHEMA_REFUSED")
        parts = {}
        for role, value in pack["files"].items():
            if type(value) is not str or not value:
                raise Refused("PACK_MEMBER_REFUSED")
            decoded = base64.b64decode(value, validate=True)
            if base64.b64encode(decoded).decode("ascii") != value:
                raise Refused("PACK_MEMBER_REFUSED")
            parts[role] = decoded
        return parts
    except (UnicodeError, binascii.Error, json.JSONDecodeError, RecursionError):
        raise Refused("PACK_SCHEMA_REFUSED") from None


def receiver_arguments(raw, *, oci_manifest=None):
    """Check pins before any future host call. Pass raw privately via stdin."""
    admit_pack(raw, PACK_SHA256)
    if type(IMAGE_ID) is not str or not re.fullmatch("sha256:[0-9a-f]{64}", IMAGE_ID):
        raise Refused("IMAGE_PIN_REQUIRED")
    image = IMAGE_ID
    if oci_manifest is not None:
        # Docker's classic store addresses the config. The containerd store
        # can instead expose this exact manifest as the locally loaded ID.
        if (type(oci_manifest) is not bytes or not 0 < len(oci_manifest) <= 4096
                or "sha256:" + hashlib.sha256(oci_manifest).hexdigest() != IMAGE_MANIFEST):
            raise Refused("IMAGE_MANIFEST_DIGEST_REFUSED")
        descriptor = json.loads(oci_manifest)
        if (descriptor.get("schemaVersion") != 2
                or descriptor.get("mediaType") != "application/vnd.oci.image.manifest.v1+json"
                or descriptor.get("config", {}).get("mediaType") != "application/vnd.oci.image.config.v1+json"
                or descriptor["config"].get("digest") != IMAGE_ID):
            raise Refused("IMAGE_CONFIG_LINK_REFUSED")
        image = IMAGE_MANIFEST
    return container_arguments(image, Path(__file__).read_text(encoding="utf-8"))


def container_arguments(image_id, worker_source):
    # The lease lives *inside* the container so a disconnected client cannot
    # extend it. Container removal drops its private tmpfs and other descendants.
    return ("/usr/bin/docker", "--host=unix:///var/run/docker.sock", "run",
            "--rm", "--interactive", "--pull=never", "--platform=linux/amd64", "--network=none", "--ipc=none",
            "--read-only", "--user=65534:65534", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=256m",
            "--memory-swap=256m", "--cpus=1", "--log-driver=none", "--no-healthcheck",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
            "--workdir=/tmp", "--entrypoint=/usr/bin/timeout", image_id,
            "--signal=KILL", str(LEASE_SECONDS), "/usr/bin/python3", "-I", "-B", "-c", worker_source)


def verify_runtime():
    if sys.platform != "linux" or os.geteuid() != 65534 or os.getegid() != 65534:
        raise Refused("ISOLATED_RUNTIME_REQUIRED")
    if not os.statvfs("/").f_flag & os.ST_RDONLY or {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise Refused("ISOLATED_RUNTIME_REQUIRED")
    status = dict(row.split(":", 1) for row in Path("/proc/self/status").read_text().splitlines() if ":" in row)
    if (status.get("NoNewPrivs", "").strip() != "1"
            or any(status.get(k, "").strip() != "0000000000000000"
                   for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb"))):
        raise Refused("ISOLATED_RUNTIME_REQUIRED")
    mounts = [line.split(" - ", 1) for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    temporary = [(left.split()[5].split(","), right.split()[0])
                 for left, right in mounts if left.split()[4] == "/tmp"]
    if (len(temporary) != 1 or temporary[0][1] != "tmpfs"
            or not {"rw", "nosuid", "nodev", "noexec"} <= set(temporary[0][0])):
        raise Refused("PRIVATE_TMPFS_REQUIRED")


def run_acceptance(parts):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="catalogue-test-") as directory:
        root = Path(directory)
        for role in ROLES:
            (root / role).write_bytes(parts[role])
        # Only the fixed verdict crosses this boundary. Stderr and private HTML
        # never reach the outer job; tmpfs bounds a noisy/broken driver's output.
        with tempfile.TemporaryFile(dir=root) as output:
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(root / "acceptance")], cwd=root,
                env={"PATH": "/usr/bin:/bin", "HOME": directory, "TMPDIR": directory, "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                timeout=LEASE_SECONDS - 10, check=False)
            output.seek(0)
            stdout = output.read(513)
        if result.returncode or len(stdout) > 512:
            raise Refused("ACCEPTANCE_FAILED")
        try:
            verdict = json.loads(stdout)
            if canonical(verdict) != canonical(PASS):
                raise Refused("ACCEPTANCE_RECEIPT_REFUSED")
            # Reject duplicate JSON keys, even when the last value says PASS.
            keys = json.loads(stdout, object_pairs_hook=lambda pairs: [key for key, _ in pairs])
            if len(keys) != len(PASS):
                raise Refused("ACCEPTANCE_RECEIPT_REFUSED")
        except (UnicodeError, json.JSONDecodeError, RecursionError):
            raise Refused("ACCEPTANCE_RECEIPT_REFUSED") from None
    return PASS.copy()


def main():
    try:
        if PACK_SHA256 is None:
            raise Refused("PACK_PIN_REQUIRED")
        verify_runtime()
        parts = admit_pack(sys.stdin.buffer.read(MAX_PACK_BYTES + 1), PACK_SHA256)
        result = run_acceptance(parts)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError):
        print('{"status":"BLOCKED"}')
        return 1
    print(canonical(result).decode("ascii"))
    return 0


# This public component has no active registration. Synthetic tests set their
# own fixture value in the disposable copy after loading the module.
PACK_SHA256 = None


if __name__ == "__main__":
    raise SystemExit(main())
