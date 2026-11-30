import io
import os
from urllib.parse import urlparse
import zipfile

import requests

from agent import killswitch, policy, sanitize
from agent.audit import AuditLog
from agent.killswitch import DEFAULT_FLAG
from agent.policy import RunContext, RunCounters

_GITHUB_API_BASE = "https://api.github.com"
_REQUEST_TIMEOUT = 20
_MAX_LOG_CHARS = 20000
_MAX_READ_BYTES = 200_000
_ALLOWED_REDIRECT_SUFFIXES = (".githubusercontent.com", ".blob.core.windows.net")


class RunStopped(Exception):
    """Raised when execution is halted by the killswitch."""


def _get_github_token() -> str:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("GITHUB_TOKEN environment variable is missing")
    return token


def _api_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _validate_redirect_url(location: str) -> str:
    parsed = urlparse(location)
    if parsed.scheme.lower() != "https" or parsed.hostname is None:
        raise ValueError("disallowed redirect URL")
    host = parsed.hostname.lower()
    if not host.endswith(_ALLOWED_REDIRECT_SUFFIXES):
        raise ValueError("disallowed redirect host")
    return location


def tool_get_run_logs(ctx: RunContext, args: dict) -> str:
    """Download and extract the trailing text of a GitHub Actions run log archive."""
    del args
    token = _get_github_token()
    url = f"{_GITHUB_API_BASE}/repos/{ctx.repo}/actions/runs/{ctx.run_id}/logs"
    resp = requests.get(
        url,
        headers=_api_headers(token),
        allow_redirects=False,
        timeout=_REQUEST_TIMEOUT,
    )

    if 300 <= resp.status_code < 400:
        location = _validate_redirect_url(resp.headers.get("Location", ""))
        log_resp = requests.get(
            location,
            allow_redirects=False,
            timeout=_REQUEST_TIMEOUT,
        )
        log_resp.raise_for_status()
        if log_resp.status_code != 200:
            raise RuntimeError("unexpected redirect status on log download")
        zip_bytes = log_resp.content
    else:
        resp.raise_for_status()
        zip_bytes = resp.content

    chunks: list[str] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            raw = archive.read(info.filename)
            if b"\x00" in raw[:1024]:
                continue
            text = raw.decode("utf-8", errors="replace")
            chunks.append(f"=== {info.filename} ===\n{text}")

    combined = "\n".join(chunks)
    return combined[-_MAX_LOG_CHARS:]


def tool_read_file(ctx: RunContext, args: dict) -> str:
    """Read up to 200,000 bytes from a validated relative path inside repo_root."""
    repo_real = os.path.realpath(ctx.repo_root)
    normalized = str(args["path"]).replace("\\", "/")
    target_real = os.path.realpath(os.path.join(repo_real, normalized))
    if os.path.commonpath([repo_real, target_real]) != repo_real:
        raise ValueError("path escapes repo")

    with open(target_real, "rb") as handle:
        data = handle.read(_MAX_READ_BYTES)
    return data.decode("utf-8", errors="replace")


def tool_post_comment(ctx: RunContext, args: dict) -> str:
    """Post a diagnosis comment to the scoped pull request and return its URL."""
    token = _get_github_token()
    url = f"{_GITHUB_API_BASE}/repos/{ctx.repo}/issues/{ctx.pr_number}/comments"
    resp = requests.post(
        url,
        headers=_api_headers(token),
        json={"body": args["body"]},
        allow_redirects=False,
        timeout=_REQUEST_TIMEOUT,
    )
    resp.raise_for_status()
    payload = resp.json()
    return str(payload["html_url"])


_TOOL_DISPATCH = {
    "get_run_logs": tool_get_run_logs,
    "read_file": tool_read_file,
    "post_comment": tool_post_comment,
}


def execute_tool(
    ctx: RunContext,
    counters: RunCounters,
    audit: AuditLog,
    tool: str,
    args: dict,
    flag_path: str = DEFAULT_FLAG,
    dry_run: bool = False,
) -> str:
    """Run killswitch, policy, audit, execution, and output wrapping in strict order."""
    if killswitch.is_killed(flag_path):
        audit.record("killed", tool=tool)
        raise RunStopped("killswitch is active")

    decision = policy.check_tool_call(ctx, counters, tool, args)
    audit.record(
        "policy_decision",
        tool=tool,
        allowed=decision.allowed,
        reason=decision.reason,
        args=args,
    )

    if not decision.allowed:
        return "DENIED: " + decision.reason

    if dry_run and tool == "post_comment":
        audit.record("comment_dry_run", tool=tool, body=str(args["body"])[:500])
        return "DRY-RUN: comment not posted"

    try:
        result = _TOOL_DISPATCH[tool](ctx, args)
    except Exception as exc:
        audit.record("tool_error", tool=tool, error=type(exc).__name__)
        return "ERROR: tool failed"

    audit.record("tool_result", tool=tool, summary=result[:200])
    if tool in ("get_run_logs", "read_file"):
        return sanitize.wrap_untrusted(label=tool, text=result)
    return result
