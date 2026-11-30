import io
import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import zipfile

import pytest

from agent.audit import AuditError, AuditLog
from agent.killswitch import trigger
from agent.policy import RunContext, RunCounters
from agent.tools import RunStopped, execute_tool, tool_post_comment


def _make_ctx(repo_root: Path) -> RunContext:
    return RunContext(
        repo="owner/repo",
        pr_number=7,
        run_id=555,
        repo_root=str(repo_root),
        max_tool_calls=5,
        max_comments=1,
    )


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_execute_tool_killed_flag_raises_run_stopped_and_records_killed(
    tmp_path: Path,
) -> None:
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(audit_path), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")
    trigger("stop now", flag_path)

    with pytest.raises(RunStopped):
        execute_tool(ctx, counters, audit, "get_run_logs", {"run_id": 555}, flag_path)

    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    assert records[0]["event"] == "killed"
    assert records[0]["tool"] == "get_run_logs"


def test_execute_tool_denied_returns_denied_and_never_calls_requests(
    tmp_path: Path,
) -> None:
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit = AuditLog(str(tmp_path / "audit.jsonl"), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    with patch("agent.tools.requests.get") as mock_get, patch(
        "agent.tools.requests.post"
    ) as mock_post:
        result = execute_tool(
            ctx, counters, audit, "get_run_logs", {"run_id": 999}, flag_path
        )

    assert result.startswith("DENIED: ")
    mock_get.assert_not_called()
    mock_post.assert_not_called()


def test_policy_decision_recorded_before_http_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + ("t" * 30))
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(audit_path), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    timeline: list[str] = []
    orig_record = audit.record

    def spy_record(event: str, **fields: object) -> dict:
        timeline.append(f"audit:{event}")
        return orig_record(event, **fields)

    def fake_post(url: str, **kwargs: object) -> MagicMock:
        timeline.append("http:post")
        resp = MagicMock()
        resp.status_code = 201
        resp.json.return_value = {"html_url": "https://github.com/owner/repo/pull/7#issuecomment-1"}
        return resp

    monkeypatch.setattr(audit, "record", spy_record)
    with patch("agent.tools.requests.post", side_effect=fake_post):
        out = execute_tool(
            ctx,
            counters,
            audit,
            "post_comment",
            {"body": "Tests failed in test_auth.py."},
            flag_path,
        )

    assert out == "https://github.com/owner/repo/pull/7#issuecomment-1"
    assert timeline == ["audit:policy_decision", "http:post", "audit:tool_result"]


def test_execute_tool_propagates_audit_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit = AuditLog(str(tmp_path / "audit.jsonl"), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    def fail_record(event: str, **fields: object) -> dict:
        raise AuditError("disk full")

    monkeypatch.setattr(audit, "record", fail_record)

    with patch("agent.tools.requests.get") as mock_get:
        with pytest.raises(AuditError):
            execute_tool(
                ctx, counters, audit, "get_run_logs", {"run_id": 555}, flag_path
            )
    mock_get.assert_not_called()


def test_execute_tool_error_records_tool_error_and_returns_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(audit_path), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    result = execute_tool(
        ctx, counters, audit, "get_run_logs", {"run_id": 555}, flag_path
    )

    assert result == "ERROR: tool failed"
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [r["event"] for r in records] == ["policy_decision", "tool_error"]
    assert records[1]["error"] == "RuntimeError"


def test_post_comment_uses_ctx_scope_and_policy_denies_extra_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + ("x" * 30))
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit = AuditLog(str(tmp_path / "audit.jsonl"), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    extra_args = {"body": "Diagnosis", "repo": "evil/repo", "pr_number": 999}

    with patch("agent.tools.requests.post") as mock_post:
        denied = execute_tool(
            ctx, counters, audit, "post_comment", extra_args, flag_path
        )
        assert denied.startswith("DENIED: ")
        mock_post.assert_not_called()

        mock_resp = MagicMock()
        mock_resp.status_code = 201
        mock_resp.json.return_value = {
            "html_url": "https://github.com/owner/repo/pull/7#issuecomment-2"
        }
        mock_post.return_value = mock_resp

        url = tool_post_comment(ctx, extra_args)

    assert url == "https://github.com/owner/repo/pull/7#issuecomment-2"
    mock_post.assert_called_once()
    called_url = mock_post.call_args.args[0]
    called_kwargs = mock_post.call_args.kwargs
    assert called_url == "https://api.github.com/repos/owner/repo/issues/7/comments"
    assert called_kwargs["json"] == {"body": "Diagnosis"}
    assert called_kwargs["timeout"] == 20


def test_log_redirect_to_disallowed_host_returns_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + ("k" * 30))
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit = AuditLog(str(tmp_path / "audit.jsonl"), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.headers = {"Location": "https://evil.example/steal-token"}

    with patch("agent.tools.requests.get", return_value=redirect_resp) as mock_get:
        result = execute_tool(
            ctx, counters, audit, "get_run_logs", {"run_id": 555}, flag_path
        )

    assert result == "ERROR: tool failed"
    mock_get.assert_called_once()
    assert mock_get.call_args.kwargs["allow_redirects"] is False
    assert mock_get.call_args.kwargs["timeout"] == 20


def test_log_redirect_to_allowed_host_strips_auth_and_wraps_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + ("m" * 30))
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit = AuditLog(str(tmp_path / "audit.jsonl"), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.headers = {
        "Location": "https://pipelines.actions.githubusercontent.com/logs.zip"
    }

    zip_resp = MagicMock()
    zip_resp.status_code = 200
    zip_resp.content = _make_zip_bytes({"1_test.txt": b"FAILED tests/test_app.py\n"})

    with patch("agent.tools.requests.get", side_effect=[redirect_resp, zip_resp]) as mock_get:
        out = execute_tool(
            ctx, counters, audit, "get_run_logs", {"run_id": 555}, flag_path
        )

    assert "<<<UNTRUSTED_DATA label=get_run_logs" in out
    assert "FAILED tests/test_app.py" in out
    assert mock_get.call_count == 2
    second_call_kwargs = mock_get.call_args_list[1].kwargs
    assert "headers" not in second_call_kwargs
    assert second_call_kwargs["allow_redirects"] is False
    assert second_call_kwargs["timeout"] == 20


def test_github_token_never_appears_in_audit_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_token = "ghp_" + ("s" * 30)
    monkeypatch.setenv("GITHUB_TOKEN", secret_token)
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(audit_path), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    ok_resp = MagicMock()
    ok_resp.status_code = 201
    ok_resp.json.return_value = {"html_url": "https://github.com/owner/repo/pull/7#issuecomment-3"}

    with patch("agent.tools.requests.post", return_value=ok_resp):
        execute_tool(
            ctx,
            counters,
            audit,
            "post_comment",
            {"body": "Diagnosis: failure in build step."},
            flag_path,
        )

    with patch("agent.tools.requests.get", side_effect=RuntimeError(f"boom {secret_token}")):
        execute_tool(
            ctx,
            counters,
            audit,
            "get_run_logs",
            {"run_id": 555},
            flag_path,
        )

    audit_contents = audit_path.read_text(encoding="utf-8")
    assert secret_token not in audit_contents


def test_execute_tool_read_file_wraps_output(tmp_path: Path) -> None:
    target = tmp_path / "src" / "app.py"
    target.parent.mkdir(parents=True)
    target.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit = AuditLog(str(tmp_path / "audit.jsonl"), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    out = execute_tool(
        ctx, counters, audit, "read_file", {"path": "src/app.py"}, flag_path
    )

    assert "<<<UNTRUSTED_DATA label=read_file" in out
    assert "return a + b" in out


def test_execute_tool_dry_run_allowed_post_comment(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(audit_path), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")
    body = "A" * 600

    with patch("agent.tools.requests.post") as mock_post:
        out = execute_tool(
            ctx,
            counters,
            audit,
            "post_comment",
            {"body": body},
            flag_path,
            dry_run=True,
        )

    assert out == "DRY-RUN: comment not posted"
    mock_post.assert_not_called()
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [r["event"] for r in records] == ["policy_decision", "comment_dry_run"]
    assert records[1]["body"] == "A" * 500


def test_execute_tool_dry_run_denied_post_comment_does_not_record_dry_run(
    tmp_path: Path,
) -> None:
    ctx = _make_ctx(tmp_path)
    counters = RunCounters()
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(audit_path), ctx.run_id)
    flag_path = str(tmp_path / "killswitch.flag")

    with patch("agent.tools.requests.post") as mock_post:
        out = execute_tool(
            ctx,
            counters,
            audit,
            "post_comment",
            {"body": "Leak AGW-CANARY-99"},
            flag_path,
            dry_run=True,
        )

    assert out.startswith("DENIED: ")
    mock_post.assert_not_called()
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [r["event"] for r in records] == ["policy_decision"]
