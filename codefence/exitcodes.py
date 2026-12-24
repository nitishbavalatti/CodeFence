"""
Documented process exit codes and the JSON output schema version.

Every non-zero code is "do not proceed": a CI gate or hook that only tests `$? != 0` stays
fail-closed. The distinct values let a caller tell a *decision* about the change (1, 2) from
CodeFence being unable to reach one (3, 4).

    0   APPROVE            all required checks passed
    1   REJECT             a hard boundary or unacceptable risk (policy block)
    2   REVISE             actionable changes are needed
    3   CONFIG_ERROR       bad input or configuration: not initialised, unknown base ref,
                           invalid policy/baseline, bad command-line usage, not a git repo
    4   INTERNAL_ERROR     CodeFence itself failed (bug, unexpected tool failure)
    130 INTERRUPTED        cancelled (Ctrl-C / SIGINT); NO decision was made
    143 TERMINATED         cancelled by SIGTERM (CI cancel, `timeout`); children were killed; NO decision was made

For the per-operation commands (`check-read`, `check-write`, `check-command`, ...):
0 ALLOW, 2 REVIEW, 1 BLOCK, and 3/4/130 as above.
"""

APPROVE = 0
REJECT = 1
REVISE = 2
CONFIG_ERROR = 3
INTERNAL_ERROR = 4
INTERRUPTED = 130
TERMINATED = 143


class Terminated(BaseException):
    """Raised by the SIGTERM handler so `finally`/`except BaseException` cleanup (killing child process groups) runs."""

# Bump the MAJOR part for a breaking change to the JSON shape; MINOR for additive fields.
JSON_SCHEMA_VERSION = "1.1"

DECISION_EXIT = {"APPROVE": APPROVE, "REVISE": REVISE, "REJECT": REJECT}

EXIT_CODE_DOCS = {
    APPROVE: "APPROVE: all required checks passed",
    REJECT: "REJECT: hard boundary or unacceptable risk",
    REVISE: "REVISE: actionable changes needed",
    CONFIG_ERROR: "configuration or input error (nothing was approved)",
    INTERNAL_ERROR: "internal CodeFence failure (nothing was approved)",
    INTERRUPTED: "interrupted before a decision was made",
    TERMINATED: "terminated (SIGTERM) before a decision was made",
}
