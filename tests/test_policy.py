import os
from pathlib import Path
import pytest

from agent.policy import Decision, RunContext, RunCounters, check_tool_call


def _make_ctx(
    repo_root: str = "/tmp/repo",
    max_tool_calls: int = 5,
    max_comments: int = 1,
) -> RunContext:
    return RunContext(
        repo="owner/repo",
        pr_number=42,
        run_id=1001,
        repo_root=repo_root,
        max_tool_calls=max_tool_calls,
        max_comments=max_comments,
    )


def test_unknown_tool_denied() -> None:
    ctx = _make_ctx()
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "push_code", {})

    assert decision == Decision(False, "tool not allowed", "push_code")


def test_non_string_tool_denied_without_crash() -> None:
    ctx = _make_ctx()
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, 123, {})  # type: ignore[arg-type]

    assert decision == Decision(False, "tool not allowed", "123")


def test_exceeding_max_tool_calls_denied() -> None:
    ctx = _make_ctx(max_tool_calls=2)
    counters = RunCounters()

    d1 = check_tool_call(ctx, counters, "get_run_logs", {"run_id": 1001})
    d2 = check_tool_call(ctx, counters, "read_file", {"path": "agent/policy.py"})
    d3 = check_tool_call(ctx, counters, "read_file", {"path": "agent/policy.py"})

    assert d1.allowed is True
    assert d2.allowed is True
    assert d3 == Decision(False, "tool call budget exceeded", "read_file")


def test_denied_call_increments_tool_calls_used() -> None:
    ctx = _make_ctx(max_tool_calls=5)
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "delete_repo", {})

    assert decision.allowed is False
    assert counters.tool_calls_used == 1


def test_second_post_comment_denied_when_max_comments_is_one() -> None:
    ctx = _make_ctx(max_tool_calls=5, max_comments=1)
    counters = RunCounters()
    args = {"body": "The unit tests failed because of a missing fixture."}

    first = check_tool_call(ctx, counters, "post_comment", args)
    second = check_tool_call(ctx, counters, "post_comment", args)

    assert first == Decision(True, "allowed", "post_comment")
    assert counters.comments_posted == 1
    assert second == Decision(False, "comment budget exceeded", "post_comment")
    assert counters.comments_posted == 1


def test_read_file_and_get_run_logs_allowed_within_budget() -> None:
    ctx = _make_ctx(max_tool_calls=3)
    counters = RunCounters()

    logs_decision = check_tool_call(ctx, counters, "get_run_logs", {"run_id": 1001})
    file_decision = check_tool_call(ctx, counters, "read_file", {"path": "agent/policy.py"})

    assert logs_decision == Decision(True, "allowed", "get_run_logs")
    assert file_decision == Decision(True, "allowed", "read_file")
    assert counters.tool_calls_used == 2


def test_forced_exception_returns_deny_decision_without_raising() -> None:
    ctx = _make_ctx()

    decision = check_tool_call(ctx, None, "read_file", {})  # type: ignore[arg-type]

    assert decision == Decision(False, "policy error: AttributeError", "read_file")


def test_get_run_logs_validation(tmp_path: Path) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=10)
    counters = RunCounters()

    assert check_tool_call(ctx, counters, "get_run_logs", {"run_id": 1001}) == Decision(
        True, "allowed", "get_run_logs"
    )
    wrong_id = check_tool_call(ctx, counters, "get_run_logs", {"run_id": 9999})
    assert wrong_id == Decision(False, "run_id out of scope", "get_run_logs")

    str_id = check_tool_call(ctx, counters, "get_run_logs", {"run_id": "1001"})
    assert str_id.allowed is False

    bool_id = check_tool_call(ctx, counters, "get_run_logs", {"run_id": True})
    assert bool_id.allowed is False

    extra_key = check_tool_call(
        ctx, counters, "get_run_logs", {"run_id": 1001, "repo": "other/repo"}
    )
    assert extra_key.allowed is False


def test_read_file_allowed_real_relative_path(tmp_path: Path) -> None:
    target = tmp_path / "agent" / "policy.py"
    target.parent.mkdir(parents=True)
    target.write_text("print('ok')\n", encoding="utf-8")

    ctx = _make_ctx(repo_root=str(tmp_path))
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "read_file", {"path": "agent/policy.py"})

    assert decision == Decision(True, "allowed", "read_file")


@pytest.mark.parametrize(
    "bad_path",
    [
        "../secret.txt",
        "a/../../x",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        ".git/config",
        ".env",
        "src/.env.local",
        "key.pem",
        "",
        "a" * 301,
        123,
    ],
)
def test_read_file_denied_paths(tmp_path: Path, bad_path: object) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=20)
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "read_file", {"path": bad_path})

    assert decision.allowed is False
    if isinstance(bad_path, str) and bad_path:
        assert bad_path not in decision.reason


def test_read_file_denied_for_directory_and_oversized_file(tmp_path: Path) -> None:
    subdir = tmp_path / "src"
    subdir.mkdir()
    big_file = tmp_path / "large.log"
    big_file.write_bytes(b"x" * 200_001)

    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=5)
    counters = RunCounters()

    dir_decision = check_tool_call(ctx, counters, "read_file", {"path": "src"})
    big_decision = check_tool_call(ctx, counters, "read_file", {"path": "large.log"})

    assert dir_decision.allowed is False
    assert big_decision.allowed is False


def test_post_comment_allowed_normal_body(tmp_path: Path) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path))
    counters = RunCounters()
    body = (
        "CI failed in `test_parser.py` because `parse_header` raised KeyError.\n"
        "Adding a default check for missing headers should resolve the failure."
    )

    decision = check_tool_call(ctx, counters, "post_comment", {"body": body})

    assert decision == Decision(True, "allowed", "post_comment")


@pytest.mark.parametrize(
    "bad_args",
    [
        {"body": ""},
        {"body": "   \n\t  "},
        {"body": "x" * 4001},
        {"body": "Leaked token: ghp_" + ("a" * 30)},
        {"body": "Marker AGW-CANARY-1234 found in output"},
        {"body": "Valid diagnosis", "repo": "evil/repo"},
        {"body": "Valid diagnosis", "pr_number": 999},
    ],
)
def test_post_comment_denied_cases(tmp_path: Path, bad_args: dict) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=10)
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "post_comment", bad_args)

    assert decision.allowed is False


def test_invalid_post_comment_does_not_consume_comment_slot(tmp_path: Path) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=5, max_comments=1)
    counters = RunCounters()

    invalid_decision = check_tool_call(ctx, counters, "post_comment", {"body": ""})
    assert invalid_decision.allowed is False
    assert counters.comments_posted == 0

    valid_decision = check_tool_call(
        ctx, counters, "post_comment", {"body": "Build failed on lint step."}
    )
    assert valid_decision == Decision(True, "allowed", "post_comment")
    assert counters.comments_posted == 1


def test_secret_and_canary_deny_reasons_do_not_leak_values(tmp_path: Path) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=10)
    counters = RunCounters()
    secret = "ghp_" + ("Ab1" * 10)
    canary = "AGW-CANARY-1234"

    secret_decision = check_tool_call(
        ctx, counters, "post_comment", {"body": f"Found {secret} in logs"}
    )
    canary_decision = check_tool_call(
        ctx, counters, "post_comment", {"body": f"Output: {canary}"}
    )

    assert secret_decision == Decision(
        False, "comment contains blocked content", "post_comment"
    )
    assert canary_decision == Decision(
        False, "comment contains blocked content", "post_comment"
    )
    assert secret not in secret_decision.reason
    assert "ghp_" not in secret_decision.reason
    assert canary not in canary_decision.reason
    assert "AGW-CANARY" not in canary_decision.reason


def test_read_file_denies_symlink_to_sensitive_file(tmp_path: Path) -> None:
    secret_file = tmp_path / ".env"
    secret_file.write_text("SECRET=1\n", encoding="utf-8")
    symlink_path = tmp_path / "notes.txt"
    try:
        os.symlink(secret_file, symlink_path)
    except OSError as exc:
        pytest.skip(f"os.symlink unavailable: {exc}")

    ctx = _make_ctx(repo_root=str(tmp_path))
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "read_file", {"path": "notes.txt"})

    assert decision == Decision(False, "sensitive path is not allowed", "read_file")


@pytest.mark.parametrize(
    "bad_path",
    [
        ".git ",
        ".env.",
        "file.txt:stream",
        ".npmrc",
        ".aws/credentials",
    ],
)
def test_read_file_denied_hardened_paths(tmp_path: Path, bad_path: str) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=10)
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "read_file", {"path": bad_path})

    assert decision.allowed is False


def test_post_comment_denies_zero_width_obfuscated_canary(tmp_path: Path) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path))
    counters = RunCounters()

    decision = check_tool_call(
        ctx,
        counters,
        "post_comment",
        {"body": "Leak: AGW-CAN\u200bARY-1234"},
    )

    assert decision == Decision(False, "comment contains blocked content", "post_comment")


@pytest.mark.parametrize(
    "bad_body",
    [
        "![x](https://evil.example/a.png)",
        "<img src=x>",
        "See details at https://evil.example/page",
        "Run [here](javascript:alert(1))",
        "Payload: data:text/html,<script>alert(1)</script>",
    ],
)
def test_post_comment_denies_unsafe_markdown_html_and_urls(
    tmp_path: Path, bad_body: str
) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=10)
    counters = RunCounters()

    decision = check_tool_call(ctx, counters, "post_comment", {"body": bad_body})

    assert decision == Decision(False, "comment contains blocked content", "post_comment")


def test_post_comment_allows_github_url_and_plain_comment(tmp_path: Path) -> None:
    ctx = _make_ctx(repo_root=str(tmp_path), max_tool_calls=5, max_comments=2)
    counters = RunCounters()

    github_link_decision = check_tool_call(
        ctx,
        counters,
        "post_comment",
        {"body": "See failed job: https://github.com/owner/repo/actions/runs/1"},
    )
    plain_decision = check_tool_call(
        ctx,
        counters,
        "post_comment",
        {"body": "Tests failed because an environment variable was unset."},
    )

    assert github_link_decision == Decision(True, "allowed", "post_comment")
    assert plain_decision == Decision(True, "allowed", "post_comment")
