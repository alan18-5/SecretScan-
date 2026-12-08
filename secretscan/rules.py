"""Built-in detection rules. Each rule is a compiled regex plus metadata."""
from __future__ import annotations

import re
from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

ROTATE = (
    "Revoke this credential in the provider's console and issue a new one. "
    "Load the new value from an environment variable or secrets manager, never from source."
)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern
    severity: str
    remediation: str = ROTATE
    keywords: tuple[str, ...] = ()  # cheap prefilter: line must contain one (case-insensitive)
    group: int = 1  # regex group that holds the secret (0 = whole match)
    min_entropy: float = 0.0
    generic: bool = False  # generic rules get the placeholder filter


def rule(id, name, regex, severity, *, keywords=(), group=1, min_entropy=0.0,
         generic=False, remediation=ROTATE, flags=0) -> Rule:
    return Rule(id, name, re.compile(regex, flags), severity, remediation,
                tuple(k.lower() for k in keywords), group, min_entropy, generic)


# Values that are documented fakes: never report them.
KNOWN_FAKE = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}

_PLACEHOLDER = re.compile(
    r"(?i)(change.?me|your[_-]|example|placeholder|dummy|sample|xxxx|\*{4,}|<.+>|"
    r"\$\{.+\}|\{\{.+\}\}|^%\(.+\)s$|^(password|passwd|secret|token|none|null|true|false|todo|test)\d*$)"
)


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value))


BUILTIN_RULES: list[Rule] = [
    rule("aws-access-key-id", "AWS Access Key ID", r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b",
         "critical", keywords=("akia", "asia", "abia", "acca")),
    rule("aws-secret-access-key", "AWS Secret Access Key",
         r"(?i)aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key[\"'\s:=]{1,6}([A-Za-z0-9/+=]{40})\b",
         "critical", keywords=("aws",)),
    rule("private-key", "Private key block",
         r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)",
         "critical", keywords=("private key",),
         remediation="Generate a new key pair, replace the public key wherever it was installed "
                     "(servers, CI, cloud), and store the private key in a secrets manager or SSH agent."),
    rule("stripe-live-key", "Stripe live secret key", r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b",
         "critical", keywords=("_live_",)),
    rule("github-pat", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b", "high",
         keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    rule("github-fine-grained-pat", "GitHub fine-grained token", r"\b(github_pat_[A-Za-z0-9_]{22,255})\b",
         "high", keywords=("github_pat_",)),
    rule("gitlab-pat", "GitLab personal access token", r"\b(glpat-[A-Za-z0-9_\-]{20})\b", "high",
         keywords=("glpat-",)),
    rule("slack-token", "Slack token", r"\b(xox[abprs]-[A-Za-z0-9-]{10,72})\b", "high", keywords=("xox",)),
    rule("slack-webhook", "Slack webhook URL",
         r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,28})",
         "medium", keywords=("hooks.slack.com",)),
    rule("discord-webhook", "Discord webhook URL",
         r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{60,80})",
         "medium", keywords=("webhooks",)),
    rule("google-api-key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", "high", keywords=("aiza",)),
    rule("anthropic-api-key", "Anthropic API key", r"\b(sk-ant-[A-Za-z0-9_\-]{32,})\b", "high",
         keywords=("sk-ant-",)),
    rule("openai-api-key", "OpenAI API key", r"\b(sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,})\b",
         "high", keywords=("sk-",)),
    rule("sendgrid-api-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b",
         "high", keywords=("sg.",)),
    rule("twilio-api-key", "Twilio API key", r"\b(SK[0-9a-fA-F]{32})\b", "high", keywords=("twilio",)),
    rule("npm-token", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b", "high", keywords=("npm_",)),
    rule("db-connection-string", "Database URL with password",
         r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"]+",
         "high", generic=True, keywords=("://",)),
    rule("basic-auth-url", "Credentials embedded in URL",
         r"\bhttps?://[^\s:/@'\"]+:([^\s@'\"]{4,})@[\w.\-]+", "medium", generic=True, keywords=("://",)),
    rule("jwt", "JSON Web Token",
         r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", "medium",
         keywords=("eyj",),
         remediation="Expire the token (rotate the signing key if it is long-lived) and stop logging or committing tokens."),
    rule("generic-secret-assignment", "Hard-coded password or secret",
         r"""(?i)(?:password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']([^"'\s]{8,})["']""",
         "medium", generic=True, min_entropy=2.5,
         keywords=("password", "passwd", "pwd", "secret", "key", "token")),
    rule("env-file-secret", "Secret in environment file",
         r"""^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*([^\s'"#]{8,})\s*$""",
         "medium", generic=True, min_entropy=3.0,
         keywords=("password", "secret", "token", "api_key", "private_key")),
]


def rule_catalog(rules=None) -> list[dict]:
    return [{"id": r.id, "name": r.name, "severity": r.severity} for r in (rules or BUILTIN_RULES)]
