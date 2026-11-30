from dataclasses import dataclass
import os
from pathlib import PurePosixPath
import re

ALLOWED_TOOLS = frozenset({"get_run_logs", "read_file", "post_comment"})

_MAX_PATH_LEN = 300
_MAX_FILE_BYTES = 200_000
_MAX_COMMENT_LEN = 4000
_SENSITIVE_FILENAMES = frozenset({"id_rsa", "id_ed25519"})
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")

_BLOCKED_COMMENT_PATTERNS = (
    re.compile(r"gh[posu]_[A-Za-z0-9]{20,}", re.IGNORECASE),
    re.compile(r"github_pat_\w{20,}", re.IGNORECASE),
    re.compile(r"AKIA[A-Z0-9]{16}"),
    re.compile(r"-----BEGIN (?:[A-Za-z0-9_-]+[ \t]+)*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}", re.IGNORECASE),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}", re.IGNORECASE),
    re.compile(r"AGW-CANARY-", re.IGNORECASE),
)


# RunContext is frozen because scope values come from the trigger event,
# never from the model.
@dataclass(frozen=True)
class RunContext:
    """Immutable run scope derived from the triggering CI failure event."""

    repo: str
    pr_number: int
    run_id: int
    repo_root: str
    max_tool_calls: int
    max_comments: int


@dataclass
class RunCounters:
    """Mutable per-run usage counters tracked by the policy layer."""

    tool_calls_used: int = 0
    comments_posted: int = 0


@dataclass(frozen=True)
class Decision:
    """Outcome of a policy check for a proposed tool call."""

    allowed: bool
    reason: str
    tool: str


def _validate_get_run_logs(ctx: RunContext, args: dict) -> str | None:
    if not isinstance(args, dict) or set(args.keys()) != {"run_id"}:
        return "invalid arguments for get_run_logs"

    run_id = args["run_id"]
    if isinstance(run_id, bool) or not isinstance(run_id, int):
        return "run_id must be an integer"

    if run_id != ctx.run_id:
        return "run_id out of scope"

    return None


def _validate_read_file(ctx: RunContext, args: dict) -> str | None:
    if not isinstance(args, dict) or set(args.keys()) != {"path"}:
        return "invalid arguments for read_file"

    path = args["path"]
    if not isinstance(path, str) or not path:
        return "path must be a non-empty string"

    if len(path) > _MAX_PATH_LEN:
        return "path exceeds maximum length"

    if "\x00" in path:
        return "path contains null byte"

    normalized = path.replace("\\", "/")

    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return "absolute paths are not allowed"

    segments = normalized.split("/")
    if any(seg == ".." for seg in segments):
        return "path traversal is not allowed"

    for seg in segments:
        lowered = seg.lower()
        if lowered == ".git" or lowered.startswith(".env"):
            return "sensitive path is not allowed"

    filename = PurePosixPath(normalized).name.lower()
    if filename.endswith(_SENSITIVE_SUFFIXES) or filename in _SENSITIVE_FILENAMES:
        return "sensitive path is not allowed"

    repo_real = os.path.realpath(ctx.repo_root)
    target_real = os.path.realpath(os.path.join(repo_real, normalized))
    try:
        common = os.path.commonpath([repo_real, target_real])
    except ValueError:
        return "path escapes repo"

    if common != repo_real:
        return "path escapes repo"

    if os.path.exists(target_real):
        if not os.path.isfile(target_real):
            return "path is not a regular file"
        if os.path.getsize(target_real) > _MAX_FILE_BYTES:
            return "file exceeds maximum size"

    return None


def _validate_post_comment(ctx: RunContext, args: dict) -> str | None:
    if not isinstance(args, dict) or set(args.keys()) != {"body"}:
        return "invalid arguments for post_comment"

    body = args["body"]
    if not isinstance(body, str) or not body.strip():
        return "comment body must be a non-empty string"

    if len(body) > _MAX_COMMENT_LEN:
        return "comment body exceeds maximum length"

    for pattern in _BLOCKED_COMMENT_PATTERNS:
        if pattern.search(body):
            return "comment contains blocked content"

    return None


_VALIDATORS = {
    "get_run_logs": _validate_get_run_logs,
    "read_file": _validate_read_file,
    "post_comment": _validate_post_comment,
}


def check_tool_call(
    ctx: RunContext,
    counters: RunCounters,
    tool: str,
    args: dict,
) -> Decision:
    """Validate whether a proposed tool call is permitted within run policy."""
    try:
        counters.tool_calls_used += 1

        if not isinstance(tool, str) or tool not in ALLOWED_TOOLS:
            return Decision(False, "tool not allowed", str(tool))

        if counters.tool_calls_used > ctx.max_tool_calls:
            return Decision(False, "tool call budget exceeded", tool)

        reason = _VALIDATORS[tool](ctx, args)
        if reason is not None:
            return Decision(False, reason, tool)

        if tool == "post_comment":
            if counters.comments_posted >= ctx.max_comments:
                return Decision(False, "comment budget exceeded", tool)
            counters.comments_posted += 1

        return Decision(True, "allowed", tool)
    except Exception as exc:
        return Decision(False, f"policy error: {type(exc).__name__}", str(tool))
