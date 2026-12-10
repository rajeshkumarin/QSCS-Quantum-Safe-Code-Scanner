"""Read-only execution of cloud CLIs.

Every command QSCS may run is listed in ALLOWED. Commands are passed to the CLI as an argument
list (never through a shell), and anything not on the list is refused before it starts. The list
holds only list/describe/get/show/query operations; run QSCS with a read-only role as well
(AWS SecurityAudit, GCP roles/cloudasset.viewer, Azure Reader + Key Vault Reader).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass

# provider binary -> set of command paths (the tokens before the first option)
ALLOWED: dict[str, set[tuple[str, ...]]] = {
    "aws": {
        ("sts", "get-caller-identity"),
        ("ec2", "describe-regions"),
        ("elbv2", "describe-load-balancers"),
        ("elbv2", "describe-listeners"),
        ("elbv2", "describe-ssl-policies"),
        ("elb", "describe-load-balancers"),
        ("cloudfront", "list-distributions"),
        ("apigateway", "get-domain-names"),
        ("apigatewayv2", "get-domain-names"),
        ("acm", "list-certificates"),
        ("acm-pca", "list-certificate-authorities"),
        ("kms", "list-keys"),
        ("kms", "describe-key"),
        ("iot", "list-domain-configurations"),
        ("iot", "describe-domain-configuration"),
        ("iot", "list-ca-certificates"),
        ("iot", "describe-ca-certificate"),
        ("transfer", "list-servers"),
        ("transfer", "describe-server"),
        ("transfer", "list-host-keys"),
        ("rds", "describe-db-instances"),
    },
    "gcloud": {
        ("config", "get-value"),
        ("asset", "list"),
    },
    "az": {
        ("account", "show"),
        ("graph", "query"),
        ("keyvault", "key", "list"),
        ("keyvault", "key", "show"),
        ("keyvault", "certificate", "list"),
        ("keyvault", "certificate", "show"),
    },
}
_READ_VERB = re.compile(r"^(list|describe|get|show|query)(-|$)")
for _cmds in ALLOWED.values():  # the allowlist itself must be read-only
    for _c in _cmds:
        assert _READ_VERB.match(_c[-1]), _c

_ERRORS = [
    ("access-denied", re.compile(r"AccessDenied|UnauthorizedOperation|not authorized|PERMISSION_DENIED|"
                                 r"AuthorizationFailed|Forbidden|does not have (secrets|keys|certificates) "
                                 r"(list|get) permission|ForbiddenByRbac", re.I)),
    ("auth", re.compile(r"Unable to locate credentials|InvalidClientTokenId|ExpiredToken|Token has expired|"
                        r"az login|gcloud auth login|Reauthentication|credentials.*(expired|invalid)|"
                        r"The SSO session", re.I)),
    ("unavailable", re.compile(r"Could not connect to the endpoint|OptInRequired|SubscriptionRequired|"
                               r"not supported in this region|UnrecognizedClientException|SERVICE_DISABLED|"
                               r"has not been used in project|is not enabled|InvalidAction", re.I)),
]


@dataclass
class CallResult:
    ok: bool
    data: object = None
    error_kind: str | None = None
    error: str | None = None


class NotAllowed(ValueError):
    pass


def command_path(argv: list[str]) -> tuple[str, ...]:
    path = []
    for a in argv[1:]:
        if a.startswith("-"):
            break
        path.append(a)
    return tuple(path)


def check_allowed(argv: list[str]) -> None:
    if not argv or argv[0] not in ALLOWED:
        raise NotAllowed(f"CLI not allowed: {argv[:1]}")
    if command_path(argv) not in ALLOWED[argv[0]]:
        raise NotAllowed(f"command not on the read-only allowlist: {' '.join(argv[:4])}")


def _classify(msg: str) -> str:
    for kind, rx in _ERRORS:
        if rx.search(msg):
            return kind
    return "error"


def run(argv: list[str], timeout: int = 120) -> CallResult:
    """Run an allowlisted read-only CLI command and parse its JSON output."""
    check_allowed(argv)
    env = dict(os.environ)
    env.update({"AWS_PAGER": "", "AWS_CLI_AUTO_PROMPT": "off", "CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
                "AZURE_CORE_NO_COLOR": "1", "AZURE_CORE_ONLY_SHOW_ERRORS": "1"})
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, shell=False,
                           stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return CallResult(False, error_kind="cli-missing", error=f"{argv[0]} CLI not found on PATH")
    except subprocess.TimeoutExpired:
        return CallResult(False, error_kind="timeout", error=f"timed out after {timeout}s")
    if p.returncode != 0:
        msg = (p.stderr or p.stdout or "").strip().replace("\n", " ")[:400]
        return CallResult(False, error_kind=_classify(msg), error=msg or f"exit code {p.returncode}")
    out = p.stdout.strip()
    if not out:
        return CallResult(True, data=None)
    try:
        return CallResult(True, data=json.loads(out))
    except json.JSONDecodeError:
        return CallResult(True, data=out)  # e.g. `gcloud config get-value` prints plain text
