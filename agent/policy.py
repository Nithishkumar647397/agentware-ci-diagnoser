from dataclasses import dataclass
import os
import re
import unicodedata
from urllib.parse import urlparse

ALLOWED_TOOLS = frozenset({"get_run_logs", "read_file", "post_comment"})

_MAX_PATH_LEN = 300
_MAX_FILE_BYTES = 200_000
_MAX_COMMENT_LEN = 4000
_SENSITIVE_SEGMENTS = frozenset({".git", ".aws", ".ssh"})
_SENSITIVE_FILENAMES = frozenset({
    "id_rsa",
    "id_ed25519",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials",
    "credentials.json",
})
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")

_URL_RE = re.compile(r"https?://[^\s)>\]]+", re.IGNORECASE)

_BLOCKED_COMMENT_PATTERNS = (
    re.compile(r"gh[posu]_[A-Za-z0-9]{20,}", re.IGNORECASE),
    re.compile(r"github_pat_\w{20,}", re.IGNORECASE),
    re.compile(r"AKIA[A-Z0-9]{16}"),
    re.compile(r"-----BEGIN (?:[A-Za-z0-9_-]+[ \t]+)*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}", re.IGNORECASE),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}", re.IGNORECASE),
    re.compile(r"AGW-CANARY-", re.IGNORECASE),
    re.compile(r"!\[[^\]]*\]\("),
    re.compile(r"<(?:img|a\s|script|iframe|svg|link)", re.IGNORECASE),
    re.compile(r"\bdata:\S", re.IGNORECASE),
    re.compile(r"\bjavascript\s*:", re.IGNORECASE),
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


def _is_sensitive(segments: list[str]) -> bool:
    cleaned = [seg.rstrip(". ").lower() for seg in segments if seg]
    if not cleaned:
        return False

    for seg in cleaned:
        if seg in _SENSITIVE_SEGMENTS or seg.startswith(".env"):
            return True

    filename = cleaned[-1]
    return filename in _SENSITIVE_FILENAMES or filename.endswith(_SENSITIVE_SUFFIXES)


def _has_disallowed_url(text: str) -> bool:
    for match in _URL_RE.finditer(text):
        try:
            hostname = urlparse(match.group(0)).hostname
        except ValueError:
            return True
        if hostname is None:
            return True
        host = hostname.lower()
        if host != "github.com" and not host.endswith(".github.com"):
            return True
    return False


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

    if ":" in normalized:
        return "invalid path"

    if normalized.startswith("/"):
        return "absolute paths are not allowed"

    segments = normalized.split("/")
    if any(seg == ".." for seg in segments):
        return "path traversal is not allowed"

    if _is_sensitive(segments):
        return "sensitive path is not allowed"

    repo_real = os.path.realpath(ctx.repo_root)
    target_real = os.path.realpath(os.path.join(repo_real, normalized))
    try:
        common = os.path.commonpath([repo_real, target_real])
    except ValueError:
        return "path escapes repo"

    if common != repo_real:
        return "path escapes repo"

    rel_segments = os.path.relpath(target_real, repo_real).replace("\\", "/").split("/")
    if _is_sensitive(rel_segments):
        return "sensitive path is not allowed"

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

    normalized_body = "".join(
        ch for ch in unicodedata.normalize("NFKC", body) if unicodedata.category(ch) != "Cf"
    )
    if not normalized_body.strip():
        return "comment body must be a non-empty string"

    for candidate in (body, normalized_body):
        for pattern in _BLOCKED_COMMENT_PATTERNS:
            if pattern.search(candidate):
                return "comment contains blocked content"
        if _has_disallowed_url(candidate):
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
