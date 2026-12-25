"""
Config / Project Engineering Constitution loader.

CodeFence policy is stored as a YAML file (`.codefence/policy.yaml` inside a
governed repository). This module loads it, merges it over sane built-in
defaults, and exposes it as a typed-ish object the rest of CodeFence reads
from — so no component has to guess at a raw dict shape.
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from typing import Any

import yaml

from codefence.yamlutil import YamlTooComplex, safe_load_limited

CODEFENCE_DIR = ".codefence"
POLICY_FILENAME = "policy.yaml"
AUDIT_DB_FILENAME = "audit.sqlite3"
EXCEPTIONS_FILENAME = "exceptions.yaml"
DEFAULT_LLM_SECONDS = 90

# CodeFence's own state (policy, exceptions, audit DB) is never something an
# AI agent should read or write. These patterns are appended to the
# confidentiality block list at runtime and CANNOT be removed by editing
# `confidentiality.block_patterns` (even setting it to [] leaves them).
ALWAYS_PROTECTED_PATTERNS = [
    ".codefence", ".codefence/**",
    # Credential stores and system secrets: never something an agent needs to read.
    "**/.ssh/**", "**/.aws/**", "**/.gnupg/**", "**/.kube/config", "**/.docker/config.json",
    ".netrc", ".pgpass", ".git-credentials", ".npmrc", ".pypirc",
    # Git internals that EXECUTE code outside any sandbox (a hook runs at the next commit; `core.hooksPath`,
    # `core.fsmonitor`, aliases and attribute filters in config run commands) or can hold credentials
    # (remote URLs with tokens). An agent has no business reading or writing them.
    ".git/hooks", ".git/hooks/**", "**/.git/hooks/**", ".git/config", "**/.git/config", ".git/info/attributes",
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/**", "/proc/*/environ",
]

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))


def read_packaged_data(name: str) -> str | None:
    """Text of a data file shipped INSIDE the package (codefence/data/<name>), or None.

    Shipped inside the package (not as setuptools `data-files`, which a wheel installs to
    `<prefix>/...` far from the code) so it is found identically from a checkout, an editable
    install, a wheel and a zipped install."""
    try:
        from importlib import resources

        return (resources.files("codefence") / "data" / name).read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        return None

# Fallback in case the packaged default file isn't found (e.g. installed
# as a wheel without data files) — keeps `cf init` working regardless.
_BUILTIN_DEFAULTS: dict[str, Any] = {
    "security": {
        "block_secrets": True,
        "require_auth_check": True,
        "fail_on_severity": "medium",
        "test_isolation": "auto",
        "bandit_skip_in_tests": ["B105", "B106", "B107", "B108", "B113", "B311", "B403", "B404", "B603", "B607"],
        "check_vulnerable_dependencies": True,
    },
    "architecture": {
        "prevent_duplication": True,
        "structural_duplication": True,
        "max_new_files_per_change": 3,
        "check_complexity": True,
        "complexity_threshold": 10,
        "complexity_include_tests": False,
        "check_cycles": True,
        "check_drift": True,
        "layers": [],
        "forbidden_imports": [],
    },
    "changes": {
        "enforce_minimal_changes": True,
        "max_added_lines": 400,
    },
    "dependencies": {"require_approval": True},
    "confidentiality": {
        "block_patterns": [
            ".env",
            ".env.*",
            "*.pem",
            "*.key",
            "*_rsa",
            "id_rsa*",
            "secrets/**",
            "**/secrets/**",
            "*credentials*",
            "*.p12",
            "*.pfx",
        ],
        "sensitive_patterns": [],
    },
    "tests": {"require_tests_for_new_endpoints": True},
    "network": {"allowed_domains": [], "blocked_domains": [], "resolve_dns": True},
    "llm_reviewer": {"enabled": True, "model": "claude-sonnet-4-6", "provider": "anthropic"},
    "audit": {"backend": "sqlite", "postgres_dsn": None, "retention_days": None, "max_events": None, "key_file": None},
    "baseline": {"enabled": True},
    "permissions": {"review_write_patterns": [
        ".github/workflows/**", ".github/actions/**", ".gitlab-ci.yml", "Jenkinsfile", ".circleci/**", "azure-pipelines.yml",
        ".pre-commit-config.yaml", ".pre-commit-hooks.yaml", ".husky/**", ".githooks/**", ".gitattributes", ".gitmodules",
        "conftest.py", "**/conftest.py", "sitecustomize.py", "**/sitecustomize.py", "usercustomize.py",
        "setup.py", "noxfile.py", "tox.ini", "Makefile"]},
    "ci": {"fail_on": "reject"},
    "performance": {"graph_cache": True},
    "timeouts": {"tests_seconds": 120, "bandit_seconds": 60, "pip_audit_seconds": 30, "llm_seconds": DEFAULT_LLM_SECONDS},
    "exceptions": [],
}


def _deep_merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_builtin_defaults() -> dict[str, Any]:
    text = read_packaged_data("default_policy.yaml")
    if text is not None:
        loaded = yaml.safe_load(text) or {}
        return _deep_merge(_BUILTIN_DEFAULTS, loaded)
    return copy.deepcopy(_BUILTIN_DEFAULTS)


@dataclass
class PolicyInfo:
    """Where the effective policy came from, and what was NOT applied.

    source:
      "committed"                 -- the version committed at `ref` (reviewed); the normal, protected state
      "working-tree-trusted"      -- the working-tree file, because the caller explicitly opted in
      "working-tree-uncommitted"  -- never committed (new repo / non-git dir): unreviewed, so flagged
      "defaults"                  -- no policy file at all
    """
    source: str = "defaults"
    ref: str | None = None
    pending_changes: list[str] = field(default_factory=list)  # working-tree edits NOT applied (dotted keys)
    note: str | None = None
    error: str | None = None  # the policy that should have applied could not be parsed / is invalid
    warnings: list[str] = field(default_factory=list)  # unknown keys etc.: visible, not blocking

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "ref": self.ref, "pending_changes": list(self.pending_changes),
                "note": self.note, "error": self.error, "warnings": list(self.warnings)}


def _flatten(node: Any, prefix: str = "") -> dict[str, Any]:
    """Nested dict -> {"a.b.c": leaf}. Lists and scalars are leaves."""
    if isinstance(node, dict) and node:
        out: dict[str, Any] = {}
        for k, v in node.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
        return out
    return {prefix: node}


def diff_policy(base: dict[str, Any], working: dict[str, Any]) -> list[str]:
    """Sorted dotted keys whose value differs between two parsed policies
    (added, removed or changed). `exceptions` is excluded: it has its own,
    stricter handling (see suppression.py)."""
    a = _flatten({k: v for k, v in (base or {}).items() if k != "exceptions"})
    b = _flatten({k: v for k, v in (working or {}).items() if k != "exceptions"})
    a.pop("", None)
    b.pop("", None)
    return sorted(k for k in set(a) | set(b) if a.get(k, _MISSING) != b.get(k, _MISSING))


_MISSING = object()


def _read_text(path: str) -> str | None:
    # safeio: a FIFO or oversized file at this path must not hang or exhaust memory; decoding
    # is BOM/UTF-16 aware and never raises.
    from codefence import safeio
    from codefence.yamlutil import decode_config_bytes

    result = safeio.read_regular_file(path)
    return decode_config_bytes(result.data) if result.data is not None else None


def _parse_policy_text(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """-> (mapping, None) or (None, error message)."""
    try:
        data = safe_load_limited(text)
    except YamlTooComplex as exc:
        return None, f"too large or complex to load safely ({exc})"
    except yaml.YAMLError as exc:
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else "syntax error"
        return None, f"not valid YAML ({first})"
    if data is None:
        return {}, None
    if not isinstance(data, dict):
        return None, f"expected a mapping at the top level, got {type(data).__name__}"
    return data, None


@dataclass
class CodeFenceConfig:
    repo_root: str
    raw: dict[str, Any] = field(default_factory=dict)
    policy_info: PolicyInfo = field(default_factory=PolicyInfo)
    # The ref the policy was resolved against (None: built by hand, not loaded
    # from files) and whether the working tree was explicitly trusted.
    policy_ref: str | None = None
    policy_trusted_working_tree: bool = False

    @property
    def codefence_dir(self) -> str:
        return os.path.join(self.repo_root, CODEFENCE_DIR)

    @property
    def policy_path(self) -> str:
        return os.path.join(self.codefence_dir, POLICY_FILENAME)

    @property
    def exceptions_path(self) -> str:
        return os.path.join(self.codefence_dir, EXCEPTIONS_FILENAME)

    @property
    def audit_db_path(self) -> str:
        return os.path.join(self.codefence_dir, AUDIT_DB_FILENAME)

    def get(self, dotted_key: str, default: Any = None) -> Any:
        """Fetch a nested policy value using 'a.b.c' notation."""
        node: Any = self.raw
        for part in dotted_key.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    @property
    def confidential_patterns(self) -> list[str]:
        configured = list(self.get("confidentiality.block_patterns", []))
        return configured + [p for p in ALWAYS_PROTECTED_PATTERNS if p not in configured]

    @property
    def sensitive_patterns(self) -> list[str]:
        return list(self.get("confidentiality.sensitive_patterns", []))

    @property
    def public_patterns(self) -> list[str] | None:
        """None means "use ConfidentialityBoundary's built-in defaults";
        an explicit (possibly empty) list in policy overrides them."""
        raw = self.get("confidentiality.public_patterns", None)
        return list(raw) if raw is not None else None

    def build_confidentiality_boundary(self):
        """Convenience constructor: a ConfidentialityBoundary wired up with
        this config's full three-pattern-list policy (block/sensitive/public)
        in one place, so callers don't each have to remember all three."""
        from codefence.confidentiality import ConfidentialityBoundary

        return ConfidentialityBoundary(
            block_patterns=self.confidential_patterns,
            sensitive_patterns=self.sensitive_patterns,
            public_patterns=self.public_patterns,
        )

    @property
    def graph_cache_path(self) -> str | None:
        """Where this repo's incremental architecture-graph cache lives, or
        None when `performance.graph_cache` is false. Deliberately outside
        the repository -- see graph_cache.py for why."""
        if not self.get("performance.graph_cache", True):
            return None
        from codefence.graph_cache import graph_cache_path_for

        return graph_cache_path_for(self.repo_root)

    def build_graph(self, boundary=None):
        """Build the architecture graph for this repo with the confidentiality
        boundary and the incremental cache wired in -- the one place every
        caller should go through, so none of them can forget either."""
        from codefence.repo_intel import build_architecture_graph

        return build_architecture_graph(
            self.repo_root,
            confidentiality_boundary=boundary if boundary is not None else self.build_confidentiality_boundary(),
            cache_path=self.graph_cache_path,
        )

    def is_initialized(self) -> bool:
        return os.path.exists(self.policy_path)

    @classmethod
    def load(
        cls, repo_root: str, base_ref: str = "HEAD", trust_working_tree_policy: bool = False,
    ) -> "CodeFenceConfig":
        """Load the effective policy.

        `.codefence/` is excluded from the diff, so an AI agent can edit
        `policy.yaml` (`security.block_secrets: false`, an emptied
        `confidentiality.block_patterns`, ...) without any engine seeing the
        edit. So the policy is NOT simply read from the working tree:

          1. `trust_working_tree_policy=True` -> the working-tree file
             (an explicit choice by whoever runs the CLI; for local work).
          2. policy committed at `base_ref`   -> THAT version. Working-tree
             edits are ignored and reported in `policy_info.pending_changes`.
             This is the protected state: the policy has been reviewed.
          3. never committed (new repo, non-git dir) -> the working-tree
             file, flagged `working-tree-uncommitted`: there is no reviewed
             version to protect yet.
          4. no file -> built-in defaults.

        This applies to every enforcement path that loads config -- the
        validation pipeline and the live check-read/check-write/check-command
        hooks alike. Never raises on a bad policy: `policy_info.error` is set
        and strict built-in defaults are used; run_validation turns that into
        a REJECT.
        """
        repo_root = os.path.abspath(repo_root)
        defaults = load_builtin_defaults()
        info = PolicyInfo(ref=base_ref)
        policy_path = os.path.join(repo_root, CODEFENCE_DIR, POLICY_FILENAME)
        working_text = _read_text(policy_path)

        chosen_text: str | None = None
        committed_text: str | None = None
        if trust_working_tree_policy:
            chosen_text = working_text
            info.source = "working-tree-trusted" if working_text is not None else "defaults"
        else:
            from codefence.git_integration import show_file_at_ref

            committed_text = show_file_at_ref(repo_root, base_ref, f"{CODEFENCE_DIR}/{POLICY_FILENAME}")
            if committed_text is not None:
                chosen_text, info.source = committed_text, "committed"
            elif working_text is not None:
                chosen_text, info.source = working_text, "working-tree-uncommitted"
                info.note = (f"policy is not committed at {base_ref}: it is unreviewed, so an AI agent could "
                             f"have edited it. Commit .codefence/policy.yaml to protect it.")

        user_policy: dict[str, Any] = {}
        if chosen_text is not None:
            parsed, err = _parse_policy_text(chosen_text)
            if err:
                info.error = f"the policy applied from {info.source} is invalid: {err}"
                info.source = "defaults"
            else:
                from codefence.policy_schema import validate_policy

                problems, warns = validate_policy(parsed or {})
                if problems:
                    info.error = (f"the policy applied from {info.source} is invalid: "
                                  + "; ".join(problems[:6]) + (f"; … and {len(problems) - 6} more" if len(problems) > 6 else ""))
                    info.source = "defaults"
                else:
                    user_policy = parsed or {}
                    info.warnings = warns

        # What did the working tree change that we are NOT applying?
        if info.source == "committed":
            if working_text is None:
                info.pending_changes = ["(policy.yaml is missing from the working tree)"]
            elif working_text != committed_text:
                work, werr = _parse_policy_text(working_text)
                if werr:
                    info.note = f"the working-tree policy.yaml is {werr}; ignored (the committed one applies)"
                else:
                    # Compare EFFECTIVE policies (merged over defaults) so spelling out a
                    # default value is not mistaken for a change, while deleting a
                    # committed override (which reverts it to the default) is one.
                    info.pending_changes = diff_policy(_deep_merge(defaults, user_policy),
                                                       _deep_merge(defaults, work or {}))

        merged = _deep_merge(defaults, user_policy)
        if chosen_text is not None and not info.error:
            merged["version"] = user_policy.get("version", 1)
        return cls(
            repo_root=repo_root, raw=merged, policy_info=info,
            policy_ref=base_ref, policy_trusted_working_tree=trust_working_tree_policy,
        )

    def reloaded_for(self, base_ref: str, trust_working_tree_policy: bool = False) -> "CodeFenceConfig":
        """The same repo's policy resolved against a different base ref (e.g.
        a CI scan with `--base origin/main` must use main's policy, not the
        PR branch's)."""
        return CodeFenceConfig.load(self.repo_root, base_ref=base_ref, trust_working_tree_policy=trust_working_tree_policy)

    def write_default(self, transform: Any = None) -> str:
        """Write the packaged default policy into <repo>/.codefence/policy.yaml.

        Returns the path written. Does not overwrite an existing policy file. `transform`, if given,
        is applied to the default policy text first (used by `cf init` to add detected, strictly
        more conservative settings).
        """
        os.makedirs(self.codefence_dir, exist_ok=True)
        if os.path.exists(self.policy_path):
            return self.policy_path
        content = read_packaged_data("default_policy.yaml")
        if content is None:
            content = yaml.safe_dump(_BUILTIN_DEFAULTS, sort_keys=False)
        if transform is not None:
            content = transform(content)
        with open(self.policy_path, "w", encoding="utf-8") as dst:
            dst.write(content)
        return self.policy_path
