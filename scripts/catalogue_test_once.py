"""Dispatch one admitted, private catalogue profile to the registered TEST command."""
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from apache_parity_bridge import _GitHubGet, _bounded
from article_test_actions import download
from article_test_artifact import Build
import catalogue_test_admission as admission
from seo_test_pack import MAX_PACK_BYTES, PACK_SHA256, PASS, admit_pack, canonical
from test_api_readonly_access import PIN_SHA256, private_file


DESTINATION = "jsm-catalogue-test@34.104.157.63"
COMMAND = "jsm-catalogue-test-once-v1"
PUBLIC_PR = (admission.REPO, 40, admission.PUBLIC_SOURCE_SHA)
PRIVATE_PR = (admission.SOURCE_REPO, 3401, admission.PACKAGE.sha)


@dataclass(frozen=True)
class Verdict:
    kind: str
    record_id: int
    actor_id: int
    body_sha256: str


# Bind only verified external DEC-37 verdicts. Incomplete sets refuse any transfer.
REVIEW_PINS = {
    PUBLIC_PR: (
        Verdict("comment", 7653535020, 327623967, "2997d85067c683694469c35aeb165f0d05b77613a5cfe164761dae6f8864544c"),
        Verdict("comment", 7653665822, 327623967, "fae22b04a595fcf6e2dd1a45bbb956e93ee5fbf6883eda0e45a4843e8069017b"),
    ),
    PRIVATE_PR: (
        Verdict("comment", 7653606446, 327623967, "de96584a8ceccfaf8ab005403c71091f0f00946167c009b22845c7ccee7974cf"),
        Verdict("comment", 7653611695, 327623967, "9303f18e414cb02f1c4925a3466b0bafc5dee138b4b284ed7e167be1e49bba46"),
    ),
}
SAFE_FAILURES = frozenset(("SOURCE_REVIEWS_REQUIRED", "SOURCE_HEAD_CHANGED", "SOURCE_REVIEW_CHANGED",
                           "REGISTRATION_REQUIRED", "CONTROL_ENVIRONMENT_REFUSED", "CONTROL_RUN_EXPIRED",
                           "CONTROL_REVIEW_REFUSED", "PRIVATE_READ_REQUIRED", "PACKAGE_ARCHIVE_REFUSED",
                           "PACKAGE_MEMBER_REFUSED", "TEST_RECEIPT_REFUSED", "CI_NOT_ACCEPTED", "MISSING_CI_JOBS",
                           "INCONSISTENT_CI_JOBS", "UNEXPECTED_CI_JOB"))


def registration(env):
    """No environment job is scheduled until the preexisting ID and policy match."""
    paths = admission.control_paths(env.get("GITHUB_RUN_ID"))[:3]
    public = _GitHubGet(paths)
    registered_id = admission.verify_environment(*(public.get_json(path) for path in paths))
    admission.require(str(registered_id) == env.get("REGISTERED_ENVIRONMENT_ID"), "REGISTRATION_REQUIRED")
    return registered_id


def verify_verdicts(candidate, pins, token):
    repo, number, sha = candidate
    admission.require(len(pins) == 2 and len(set((v.kind, v.record_id) for v in pins)) == 2
                      and len(set(v.body_sha256 for v in pins)) == 2, "SOURCE_REVIEWS_REQUIRED")
    pr = f"/repos/{repo}/pulls/{number}"
    paths = []
    for pin in pins:
        admission.require(pin.kind in ("comment", "review") and type(pin.record_id) is int and pin.record_id > 0
                          and type(pin.actor_id) is int and pin.actor_id > 0
                          and re.fullmatch("[a-f0-9]{64}", pin.body_sha256), "SOURCE_REVIEWS_REQUIRED")
        prefix = pr + "/reviews/" if pin.kind == "review" else f"/repos/{repo}/issues/comments/"
        paths.append(prefix + str(pin.record_id))
    api = _GitHubGet((pr, *paths), token=token)
    pull = api.get_json(pr)
    admission.require(pull.get("number") == number and pull["head"]["sha"] == sha
                      and pull["head"]["repo"]["full_name"] == repo, "SOURCE_HEAD_CHANGED")
    for pin, path in zip(pins, paths):
        row = api.get_json(path)
        target = (row.get("pull_request_url") if pin.kind == "review" else row.get("issue_url"))
        expected = "https://api.github.com" + (pr if pin.kind == "review" else f"/repos/{repo}/issues/{number}")
        admission.require(target == expected and row.get("id") == pin.record_id
                          and row["user"]["id"] == pin.actor_id and type(row.get("body")) is str
                          and sha256(row["body"].encode()).hexdigest() == pin.body_sha256
                          and ((pin.kind == "comment" and sha in row["body"])
                               or (pin.kind == "review" and row.get("commit_id") == sha
                                   and row.get("state") in ("APPROVED", "COMMENTED"))), "SOURCE_REVIEW_CHANGED")


def profile_from_zip(path):
    pin = admission.PACKAGE
    with path.open("rb") as stream:
        archive = stream.read(pin.zip_size + 1)
    admission.require(len(archive) == pin.zip_size and sha256(archive).hexdigest() == pin.zip_sha256,
                      "PACKAGE_ARCHIVE_REFUSED")
    with ZipFile(BytesIO(archive)) as zipped:
        members = zipped.infolist()
        admission.require(len(members) == 1 and members[0].filename == "profile.json"
                          and 0 < members[0].file_size <= MAX_PACK_BYTES, "PACKAGE_MEMBER_REFUSED")
        with zipped.open(members[0]) as member:
            raw = member.read(MAX_PACK_BYTES + 1)
        admission.require(len(raw) == members[0].file_size, "PACKAGE_MEMBER_REFUSED")
    admit_pack(raw, PACK_SHA256)
    return raw


def write_credentials(directory, env):
    key = env.get("CATALOGUE_TEST_ONCE_SSH_KEY")
    known = env.get("CATALOGUE_TEST_ONCE_KNOWN_HOSTS")
    admission.require(type(key) is str and 0 < len(key) <= 16384 and "\0" not in key
                      and type(known) is str and 0 < len(known) <= 16384
                      and sha256(known.encode()).hexdigest() == PIN_SHA256, "REGISTRATION_REQUIRED")
    identity, hosts = directory / "identity", directory / "known_hosts"
    private_file(identity, key.replace("\r\n", "\n").rstrip("\n") + "\n")
    private_file(hosts, known)
    return identity, hosts


def ssh_command(identity, hosts):
    return ("/usr/bin/ssh", "-F", "/dev/null", "-T", "-i", str(identity), "-p", "22",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
            "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no", "-o", "ClearAllForwardings=yes",
            "-o", "UserKnownHostsFile=" + str(hosts), "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=7", "-o", "ConnectionAttempts=1",
            "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR",
            DESTINATION, COMMAND)


def send(command, raw, report, *, run=_bounded, clock=time.time):
    expiry = int(datetime.fromisoformat(report["expires_at"]).timestamp())
    remaining = expiry - clock()
    admission.require(0 < remaining <= 900, "CONTROL_RUN_EXPIRED")
    request = dict(version=1, run_id=report["run_id"], control_sha=report["control_sha"], expires_at=expiry)
    code, output = run(command, data=canonical(request) + b"\n" + raw, limit=1024, timeout=min(160, remaining))
    receipt = dict(PASS, run_id=request["run_id"], control_sha=request["control_sha"],
                   pack_sha256=PACK_SHA256, container_removed=True)
    admission.require(code == 0 and output == canonical(receipt) + b"\n", "TEST_RECEIPT_REFUSED")
    return receipt


def execute(env):
    report = admission.collect(env)
    private_token = env.get("STOREFRONT_ACTIONS_READ_TOKEN")
    verify_verdicts(PUBLIC_PR, REVIEW_PINS[PUBLIC_PR], env.get("GITHUB_TOKEN"))
    verify_verdicts(PRIVATE_PR, REVIEW_PINS[PRIVATE_PR], private_token)
    with tempfile.TemporaryDirectory(prefix="jsm-catalogue-test-") as folder:
        directory = Path(folder)
        identity, hosts = write_credentials(directory, env)
        pin = admission.PACKAGE
        build = Build(pin.sha, str(pin.run_id), str(pin.artifact_id), pin.zip_sha256)
        path = directory / "artifact.zip"
        download(build, private_token, path, pin.zip_size, time.monotonic() + 45)
        return send(ssh_command(identity, hosts), profile_from_zip(path), report)


def main():
    preflight = sys.argv[1:] == ["check-registration"] and os.environ.get("GITHUB_JOB") == "registration"
    try:
        if preflight:
            registered = registration(os.environ)
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="ascii") as out:
                out.write(f"environment={admission.ENVIRONMENT}\nenvironment_id={registered}\n")
            return 0
        admission.require(len(sys.argv) == 1, "INVALID_OPERATION")
        receipt = execute(os.environ)
    except Exception as error:
        # Do not log subprocess output, signed URLs, API payloads, or private HTML.
        reason = error.args[0] if isinstance(error, admission.Refused) and len(error.args) == 1 else None
        safe = reason if isinstance(reason, str) and reason in SAFE_FAILURES else (
            "REGISTRATION_POLICY_UNVERIFIED" if preflight else "GITHUB_OR_TEST_VERIFICATION_FAILED")
        print(f"::error::{safe}")
        print('{"status":"BLOCKED","version":1}')
        return 1
    print(canonical(receipt).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
