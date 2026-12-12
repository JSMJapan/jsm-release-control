"""GitHub-side metadata checks for one candidate TEST operation.

No remote command, dispatch, environment mutation, signing, artifact download
or Docker action. A positive report is NOT a VM capability or a runtime receipt.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re

from apache_parity_bridge import _GitHubGet
from article_test_actions import REPO, SOURCE_REPO
from eva_test_actions import owner, repo_matches
from hostinger_preflight import policy_ready
from seo_test_pack import IMAGE_ID, IMAGE_MANIFEST, PACK_SHA256


ENVIRONMENT = "catalogue-test-once"
ENVIRONMENT_ID = 30527267963
WORKFLOW = ".github/workflows/catalogue-test-once.yml"
OPERATION = "CATALOGUE_APACHE_LOOPBACK_TEST_ONLY"
CONTROL_ID = 1427965640
CONTROL = "/repos/" + REPO
MAX_RUN_AGE = timedelta(minutes=15)
# The inner binding was validated independently against the two exact ZIP
# artifacts below. Any replacement build needs a new reviewed binding.
RECEIVER_BINDING = (
    "ef544c728dd7c20366564533d508292ff5199461240774edb2cfdcad01d9f8ea",
    "sha256:7f6c54fc319de067d33e0825b2f6361f65e3a922a317873fc081bae9e655ebba",
    "sha256:3fc0ffb876c2b162577a4d1ec1e432e6e00e2ab8370fdb211bc69364206a8228",
)


@dataclass(frozen=True)
class Build:
    repository: str
    repo_id: int
    private: bool
    workflow_id: int
    run_id: int
    sha: str
    artifact_id: int
    zip_sha256: str
    zip_size: int


RUNTIME = Build(REPO, CONTROL_ID, False, 451177873, 48984429981,
                "22786a2193ade987859836dac08e7bbdb05fcfe2", 16620463901,
                "0c33e8673671d701aee806d42a8c2803cb7859495c455ec307219b64d51db69f", 82440473)
PACKAGE = Build(SOURCE_REPO, 1391684716, True, 451179514, 48985268450,
                "a52988fc080ab86abc92dc8c2b5a3fc77a550fb4", 16621207251,
                "56b72f0df44cc430bb04b9cb305639e1e4a49b320101ac6777593711317245e6", 34261)
PUBLIC_SOURCE_SHA = "37a69ef8391886cb8d9fa5d4ead48f23e34aea71"


@dataclass(frozen=True)
class CI:
    source: Build
    sha: str
    workflow: str
    workflow_id: int
    run_id: int
    attempt: int
    event: str
    branch: str
    jobs: tuple


# Each row names a job and its allowed (attempt, ID) pairs. The latest jobs
# endpoint identifies any successful jobs carried forward by GitHub on rerun.
BASELINE = CI(PACKAGE, "a64e15fbd505ca8dac95e4c034b07ca7468e4786", "ci.yml", 375925411,
              48779373839, 3, "push", "main", (
                  ("Тесты", "success", ((3, 150669733928),)),
                  ("Поиск секретов", "success", ((3, 150669734980), (2, 149987775619), (1, 149965534856))),
                  ("Тесты компонентов", "success", ((3, 150669735616), (2, 149987853652), (1, 149965534849)))))
PRIVATE_CI = CI(PACKAGE, PACKAGE.sha, "ci.yml", 375925411, 48985268477, 1, "pull_request",
                "feat/3398-catalog-test-pack", (
                    ("Тесты", "success", ((1, 150667263968),)),
                    ("Поиск секретов", "success", ((1, 150667263721),)),
                    ("Тесты компонентов", "success", ((1, 150667264040),))))
PUBLIC_CI = (
    CI(RUNTIME, PUBLIC_SOURCE_SHA, "catalogue-test-pack-ci.yml", 451177873, 48986907453, 1,
       "pull_request", "feat/test-apache-catalog-pack", (("fixture", "success", ((1, 150672370412),)),)),
    CI(RUNTIME, PUBLIC_SOURCE_SHA, "hostinger-readonly-preflight.yml", 411680569, 48986907473, 1,
       "pull_request", "feat/test-apache-catalog-pack", (
           ("Offline Hostinger preflight", "success", ((1, 150672371038),)),
           ("Read-only fixed VPS inventory", "skipped", ((1, 150672525788),)))),
)


class Refused(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def timestamp(value):
    require(type(value) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value),
            "GITHUB_TIMESTAMP_REQUIRED")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def build_paths(pin):
    base = "/repos/" + pin.repository
    return (base, f"{base}/actions/runs/{pin.run_id}", f"{base}/actions/artifacts/{pin.artifact_id}")


def verify_build(get, pin, now):
    repo, run, artifact = (get(path) for path in build_paths(pin))
    require(all(repo_matches(row, pin.repository, pin.repo_id, pin.private)
                for row in (repo, run.get("repository"), run.get("head_repository")))
            and owner(repo.get("owner")), "BUILD_REPOSITORY_REFUSED")
    require(run.get("id") == pin.run_id and run.get("workflow_id") == pin.workflow_id
            and run.get("event") == "pull_request" and run.get("run_attempt") == 1
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and run.get("head_sha") == pin.sha, "BUILD_PROVENANCE_REFUSED")
    linked = artifact.get("workflow_run") or {}
    require(artifact.get("id") == pin.artifact_id and artifact.get("expired") is False
            and timestamp(artifact.get("expires_at")) > now
            and artifact.get("size_in_bytes") == pin.zip_size
            and artifact.get("digest") == "sha256:" + pin.zip_sha256
            and linked.get("id") == pin.run_id and linked.get("head_sha") == pin.sha
            and linked.get("repository_id") == pin.repo_id and linked.get("head_repository_id") == pin.repo_id,
            "BUILD_ARTIFACT_REFUSED")


def ci_paths(ci):
    run = f"/repos/{ci.source.repository}/actions/runs/{ci.run_id}"
    attempt = f"{run}/attempts/{ci.attempt}"
    paths = (run, attempt + "/jobs?per_page=100")
    return paths + (run + "/jobs?filter=latest&per_page=100",) if ci.attempt > 1 else paths


def verified_jobs(response, ci, *, latest):
    rows = response.get("jobs")
    expected = {name: (result, ids) for name, result, ids in ci.jobs}
    require(type(rows) is list and type(response.get("total_count")) is int
            and response["total_count"] == len(rows) and 0 < len(rows) <= len(expected), "MISSING_CI_JOBS")
    found = {}
    for row in rows:
        name = row.get("name")
        require(name in expected and name not in found, "UNEXPECTED_CI_JOB")
        result, ids = expected[name]
        identity = (row.get("run_attempt"), row.get("id"))
        require(identity in ids and (latest or identity[0] == ci.attempt)
                and row.get("run_id") == ci.run_id and row.get("head_sha") == ci.sha
                and row.get("status") == "completed" and row.get("conclusion") == result, "CI_NOT_ACCEPTED")
        found[name] = identity
    if latest:
        require(found.keys() == expected.keys(), "MISSING_CI_JOBS")
    return found


def verify_ci(get, ci):
    paths = ci_paths(ci)
    run = get(paths[0])
    require(run.get("id") == ci.run_id and run.get("workflow_id") == ci.workflow_id
            and run.get("path") == ".github/workflows/" + ci.workflow and run.get("run_attempt") == ci.attempt
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and run.get("event") == ci.event and run.get("head_sha") == ci.sha and run.get("head_branch") == ci.branch
            and all(repo_matches(run.get(k), ci.source.repository, ci.source.repo_id, ci.source.private)
                    for k in ("repository", "head_repository")), "CI_NOT_ACCEPTED")
    if ci.attempt == 1:
        verified_jobs(get(paths[1]), ci, latest=True)
        return
    this_attempt = verified_jobs(get(paths[1]), ci, latest=False)
    effective = verified_jobs(get(paths[2]), ci, latest=True)
    require({n: i for n, i in effective.items() if i[0] == ci.attempt} == this_attempt, "INCONSISTENT_CI_JOBS")


def control_paths(run_id):
    require(type(run_id) is str and re.fullmatch("[1-9][0-9]{0,14}", run_id), "RUN_ID_REFUSED")
    environment = CONTROL + "/environments/" + ENVIRONMENT
    run = CONTROL + "/actions/runs/" + run_id
    return (CONTROL, environment, environment + "/deployment-branch-policies", CONTROL + "/branches/main",
            CONTROL + "/actions/workflows/" + WORKFLOW.rsplit("/", 1)[1], run, run + "/approvals")


def verify_environment(repo, environment, branches):
    policy_ready(repo, environment, branches)
    require(repo_matches(repo, REPO, CONTROL_ID, False) and owner(repo.get("owner"))
            and environment.get("name") == ENVIRONMENT and type(environment.get("id")) is int
            and environment["id"] == ENVIRONMENT_ID
            and any(rule.get("type") == "required_reviewers" and len(rule["reviewers"]) == 1
                    and owner(rule["reviewers"][0]["reviewer"]) for rule in environment["protection_rules"]),
            "CONTROL_ENVIRONMENT_REFUSED")
    return environment["id"]


def verify_invocation(get, env, now):
    sha, run_id = env.get("GITHUB_SHA"), env.get("GITHUB_RUN_ID")
    require(type(sha) is str and re.fullmatch("[a-f0-9]{40}", sha), "CONTROL_SHA_REFUSED")
    fixed = {"GITHUB_REPOSITORY": REPO, "GITHUB_SERVER_URL": "https://github.com",
             "GITHUB_API_URL": "https://api.github.com", "GITHUB_REF": "refs/heads/main",
             "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
             "GITHUB_ACTOR": "JSMJapan", "GITHUB_TRIGGERING_ACTOR": "JSMJapan", "GITHUB_JOB": "catalogue",
             "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main", "GITHUB_WORKFLOW_SHA": sha,
             "APPROVED_SHA": sha, "APPROVED_SCOPE": OPERATION}
    require(all(env.get(k) == v for k, v in fixed.items()), "CONTROL_CONTEXT_REFUSED")
    repo, environment, branches, main, flow, run, approvals = (get(p) for p in control_paths(run_id))
    environment_id = verify_environment(repo, environment, branches)
    require(env.get("REGISTERED_ENVIRONMENT_ID") == str(environment_id), "CONTROL_ENVIRONMENT_REFUSED")
    require(main.get("protected") is True and main.get("name") == "main" and main["commit"]["sha"] == sha
            and flow.get("state") == "active" and flow.get("path") == WORKFLOW
            and type(flow.get("id")) is int and run.get("workflow_id") == flow["id"]
            and run.get("id") == int(run_id) and run.get("run_attempt") == 1 and run.get("head_sha") == sha
            and run.get("head_branch") == "main" and run.get("path") == WORKFLOW
            and run.get("event") == "workflow_dispatch" and run.get("status") == "in_progress"
            and all(owner(run.get(k)) for k in ("actor", "triggering_actor"))
            and all(repo_matches(run.get(k), REPO, CONTROL_ID, False) for k in ("repository", "head_repository")),
            "CONTROL_RUN_REFUSED")
    created = timestamp(run.get("created_at"))
    require(created <= now < created + MAX_RUN_AGE, "CONTROL_RUN_EXPIRED")
    require(type(approvals) is list and len(approvals) == 1 and approvals[0].get("state") == "approved"
            and owner(approvals[0].get("user")), "CONTROL_REVIEW_REFUSED")
    destinations = approvals[0].get("environments")
    require(type(destinations) is list and len(destinations) == 1
            and destinations[0].get("id") == environment_id and destinations[0].get("name") == ENVIRONMENT,
            "CONTROL_REVIEW_REFUSED")
    return created + MAX_RUN_AGE


def collect(env):
    """Reads GitHub only, and only from the proposed fixed protected workflow.

    Tokens stay within their own repository's fixed metadata path allowlist.
    The target must independently verify authorization, host identity, source
    reviews, archive contents and single-use redemption before actual execution.
    """
    try:
        require((PACK_SHA256, IMAGE_ID, IMAGE_MANIFEST) == RECEIVER_BINDING, "RECEIVER_BINDING_MISMATCH")
        now = datetime.now(timezone.utc)
        run_id = env.get("GITHUB_RUN_ID")
        control = _GitHubGet((*control_paths(run_id), *build_paths(RUNTIME),
                              *(path for ci in PUBLIC_CI for path in ci_paths(ci))), token=env.get("GITHUB_TOKEN"))
        expires = verify_invocation(control.get_json, env, now)
        verify_build(control.get_json, RUNTIME, now)
        for ci in PUBLIC_CI:
            verify_ci(control.get_json, ci)
        token = env.get("STOREFRONT_ACTIONS_READ_TOKEN")
        require(type(token) is str and bool(token), "PRIVATE_READ_REQUIRED")
        source = _GitHubGet((*build_paths(PACKAGE), *ci_paths(PRIVATE_CI), *ci_paths(BASELINE)), token=token)
        verify_build(source.get_json, PACKAGE, now)
        verify_ci(source.get_json, PRIVATE_CI)
        verify_ci(source.get_json, BASELINE)
        require(datetime.now(timezone.utc) < expires, "CONTROL_RUN_EXPIRED")
        return {"status": "GITHUB_METADATA_VERIFIED", "execution_authorized": False,
                "run_id": run_id, "control_sha": env["GITHUB_SHA"], "expires_at": expires.isoformat(),
                "runtime_artifact_id": RUNTIME.artifact_id, "package_artifact_id": PACKAGE.artifact_id,
                "pack_sha256": PACK_SHA256, "image_config": IMAGE_ID, "image_manifest": IMAGE_MANIFEST}
    except (AttributeError, KeyError, IndexError, TypeError, ValueError) as error:
        if isinstance(error, Refused):
            raise
        raise Refused("METADATA_SCHEMA_REFUSED") from None
