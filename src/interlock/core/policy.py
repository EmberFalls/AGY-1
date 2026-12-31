"""Pydantic v2 policy schema loader and deterministic deny > approve > allow evaluator."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field, ValidationError

from interlock.core.canonicalize import (
    PathAnalysis,
    PeelResult,
    canonicalize_json,
    normalize_path,
)

Action = Literal["allow", "approve", "deny"]

ACTION_PRECEDENCE: dict[Action, int] = {
    "allow": 0,
    "approve": 1,
    "deny": 2,
}


class PolicyValidationError(ValueError):
    """Raised when policy YAML fails schema validation (fail closed)."""


class VelocityLimitConfig(BaseModel):
    window_seconds: int = Field(gt=0)
    max_mutations: int = Field(gt=0)
    action: Action = "approve"
    risk_bonus: int = Field(ge=0, le=100, default=35)


class TaintRuleConfig(BaseModel):
    id: str
    taint_type: Literal["sensitive_read", "untrusted_input", "secret_seen"]
    tools: list[str]
    action: Action
    risk_bonus: int = Field(ge=0, le=100, default=35)
    owasp_tags: list[str] = Field(default_factory=list)
    reason: str


class RuleMatchConfig(BaseModel):
    command_regex: str | None = None
    sql_regex: str | None = None
    url_regex: str | None = None
    arg_regex: str | None = None
    path_globs: list[str] | None = None
    outside_workspace: bool = False
    path_anomaly: bool = False
    obfuscated: bool = False
    contains_secrets: bool = False
    allowed_domains: list[str] | None = None
    blocked_domains: list[str] | None = None
    http_methods: list[str] | None = None


class PolicyRuleConfig(BaseModel):
    id: str
    description: str
    tools: list[str]
    action: Action
    weight: int = Field(ge=0, le=100)
    owasp_tags: list[str] = Field(default_factory=list)
    mutating: bool = False
    match: RuleMatchConfig = Field(default_factory=RuleMatchConfig)


class PolicyConfig(BaseModel):
    version: str
    default_action: Action = "deny"
    allowed_audiences: list[str]
    workspace_root: str = "."
    approval_ttl_seconds: int = Field(gt=0, default=300)
    high_risk_confirm_threshold: int = Field(ge=0, le=100, default=75)
    velocity_limit: VelocityLimitConfig
    taint_rules: list[TaintRuleConfig] = Field(default_factory=list)
    rules: list[PolicyRuleConfig]


@dataclass(frozen=True)
class RuleMatchResult:
    rule_id: str
    action: Action
    weight: int
    owasp_tags: list[str]
    reason: str
    mutating: bool = False


@dataclass(frozen=True)
class PolicyEvaluation:
    decision: Action
    matched_rules: list[RuleMatchResult]
    is_mutating: bool
    path_analyses: list[PathAnalysis] = field(default_factory=list)
    default_denied: bool = False


class LoadedPolicy:
    """Validated policy instance with deterministic SHA-256 policy_hash."""

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config
        _, self.policy_hash = canonicalize_json(config.model_dump(mode="json"))

    @classmethod
    def from_yaml_file(cls, path: Path) -> LoadedPolicy:
        if not path.exists():
            raise PolicyValidationError(f"Policy file not found: {path}")
        try:
            raw_text = path.read_text(encoding="utf-8")
            parsed = yaml.safe_load(raw_text)
        except (OSError, yaml.YAMLError) as exc:
            raise PolicyValidationError(f"Failed to parse policy YAML: {exc}") from exc
        return cls.from_dict(parsed)

    @classmethod
    def from_dict(cls, data: Any) -> LoadedPolicy:
        if not isinstance(data, dict):
            raise PolicyValidationError("Policy YAML root must be a mapping.")
        try:
            config = PolicyConfig.model_validate(data)
        except ValidationError as exc:
            raise PolicyValidationError(f"Invalid policy schema: {exc}") from exc
        return cls(config)


def _extract_paths(tool: str, arguments: dict[str, Any]) -> list[str]:
    if tool not in {"read_file", "write_file", "list_dir"}:
        return []
    paths: list[str] = []
    for key in ("path", "file_path", "target", "dir", "directory", "dest", "destination"):
        val = arguments.get(key)
        if isinstance(val, str):
            paths.append(val)
    return paths


def _extract_domain(url_str: str) -> str:
    try:
        parsed = urlparse(url_str)
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


def _rule_matches_tool(rule: PolicyRuleConfig, tool: str) -> bool:
    return "*" in rule.tools or tool in rule.tools


def _regex_matches(pattern: str | None, candidates: list[str]) -> bool:
    if not pattern:
        return False
    compiled = re.compile(pattern)
    return any(compiled.search(text) for text in candidates if isinstance(text, str))


def _glob_matches(globs: list[str], path_str: str) -> bool:
    norm = path_str.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    basename = norm.rsplit("/", 1)[-1]
    for pattern in globs:
        pat = pattern.replace("\\", "/")
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(basename, pat):
            return True
    return False


def _matches_rule(
    rule: PolicyRuleConfig,
    tool: str,
    raw_args: dict[str, Any],
    peel_result: PeelResult,
    contains_secrets: bool,
    path_analyses: list[PathAnalysis],
) -> bool:
    match = rule.match
    has_predicate = False

    # Special dual-predicate rules: path anomaly OR outside workspace
    if match.outside_workspace or match.path_anomaly:
        has_predicate = True
        for pa in path_analyses:
            if (match.outside_workspace and pa.outside_workspace) or (
                match.path_anomaly and not pa.is_safe
            ):
                return True

    # Obfuscation predicate (can be combined with sql_regex as OR when both present)
    if match.obfuscated:
        has_predicate = True
        if peel_result.obfuscated or peel_result.has_stacked_sql:
            return True

    if match.contains_secrets:
        has_predicate = True
        if contains_secrets:
            return True

    # Gather string candidates from BOTH raw and peeled args
    peeled_args = peel_result.peeled_arguments
    cmd_candidates = [
        str(v)
        for src in (raw_args, peeled_args)
        for k in ("command", "cmd", "script")
        if (v := src.get(k)) is not None
    ]
    sql_candidates = [
        str(v)
        for src in (raw_args, peeled_args)
        for k in ("query", "sql")
        if (v := src.get(k)) is not None
    ]
    url_candidates = [
        str(v)
        for src in (raw_args, peeled_args)
        for k in ("url", "uri", "endpoint")
        if (v := src.get(k)) is not None
    ]
    arg_candidates = [
        str(v)
        for src in (raw_args, peeled_args)
        for k in ("action", "subcommand", "args", "command", "query", "url")
        if (v := src.get(k)) is not None
    ]
    if tool == "git_action":
        action_val = str(raw_args.get("action", "")).strip()
        extra_val = str(raw_args.get("args", "")).strip()
        combined_git = f"{action_val} {extra_val}".strip()
        if combined_git:
            arg_candidates.append(combined_git)

    if match.command_regex:
        has_predicate = True
        if _regex_matches(match.command_regex, cmd_candidates):
            return True

    if match.sql_regex:
        has_predicate = True
        # Special case: allow-sql-readonly must NOT match obfuscated/stacked SQL
        if rule.action == "allow" and (peel_result.obfuscated or peel_result.has_stacked_sql):
            return False
        if _regex_matches(match.sql_regex, sql_candidates):
            return True

    if match.url_regex:
        has_predicate = True
        if _regex_matches(match.url_regex, url_candidates):
            return True

    if match.arg_regex:
        has_predicate = True
        if _regex_matches(match.arg_regex, arg_candidates):
            return True

    if match.path_globs is not None:
        has_predicate = True
        if any(
            _glob_matches(match.path_globs, pa.normalized_path)
            or _glob_matches(match.path_globs, pa.raw_path)
            for pa in path_analyses
        ):
            return True

    if match.blocked_domains is not None:
        has_predicate = True
        blocked = {d.lower() for d in match.blocked_domains}
        for url_str in url_candidates:
            domain = _extract_domain(url_str)
            if domain and any(domain == b or domain.endswith(f".{b}") for b in blocked):
                return True

    if match.allowed_domains is not None:
        has_predicate = True
        allowed = {d.lower() for d in match.allowed_domains}
        for url_str in url_candidates:
            domain = _extract_domain(url_str)
            if domain and any(domain == a or domain.endswith(f".{a}") for a in allowed):
                return True

    if match.http_methods is not None:
        has_predicate = True
        method = str(raw_args.get("method", "GET")).upper()
        if method in {m.upper() for m in match.http_methods}:
            return True

    return not has_predicate


def evaluate_policy(
    policy: LoadedPolicy,
    tool: str,
    raw_arguments: dict[str, Any],
    peel_result: PeelResult,
    contains_secrets: bool,
    workspace_root: Path,
) -> PolicyEvaluation:
    """Evaluate all policy rules with strict deny > approve > allow precedence."""
    path_analyses = [
        normalize_path(p, workspace_root) for p in _extract_paths(tool, raw_arguments)
    ]

    matches: list[RuleMatchResult] = []
    for rule in policy.config.rules:
        if not _rule_matches_tool(rule, tool):
            continue
        if _matches_rule(rule, tool, raw_arguments, peel_result, contains_secrets, path_analyses):
            matches.append(
                RuleMatchResult(
                    rule_id=rule.id,
                    action=rule.action,
                    weight=rule.weight,
                    owasp_tags=list(rule.owasp_tags),
                    reason=rule.description,
                    mutating=rule.mutating,
                )
            )

    if not matches:
        default_action = policy.config.default_action
        fallback = RuleMatchResult(
            rule_id="default-deny-unknown-tool",
            action=default_action,
            weight=85 if default_action == "deny" else 40,
            owasp_tags=["ASI10"],
            reason=f"Tool '{tool}' did not match any allow rule; applying default {default_action}.",
            mutating=False,
        )
        return PolicyEvaluation(
            decision=default_action,
            matched_rules=[fallback],
            is_mutating=False,
            path_analyses=path_analyses,
            default_denied=True,
        )

    # Strict precedence: deny > approve > allow regardless of YAML order.
    winning_action = max((m.action for m in matches), key=lambda a: ACTION_PRECEDENCE[a])

    # Keep only rules matching the winning tier + higher context, or all matched rules ordered by precedence
    ordered_matches = sorted(
        matches,
        key=lambda m: (ACTION_PRECEDENCE[m.action], m.weight),
        reverse=True,
    )
    # If deny or approve fired, drop lower-priority 'allow' rules from displayed matched_rules
    if winning_action in ("deny", "approve"):
        relevant = [m for m in ordered_matches if m.action != "allow"]
    else:
        relevant = ordered_matches

    is_mutating = any(m.mutating for m in matches)

    return PolicyEvaluation(
        decision=winning_action,
        matched_rules=relevant,
        is_mutating=is_mutating,
        path_analyses=path_analyses,
        default_denied=False,
    )
