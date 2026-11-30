import json
from pathlib import Path
import pytest

from agent.audit import AuditError, AuditLog, verify_chain


def test_audit_records_are_valid_jsonl_with_valid_chain(tmp_path: Path) -> None:
    log_path = tmp_path / "traces" / "run.jsonl"
    log = AuditLog(str(log_path), run_id=101)

    r1 = log.record("run_started", repo="owner/repo")
    r2 = log.record("tool_call", tool="get_run_logs", allowed=True)
    r3 = log.record("run_finished", status="ok")

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    parsed = [json.loads(line) for line in lines]
    assert [rec["seq"] for rec in parsed] == [1, 2, 3]
    assert parsed[0]["prev_hash"] == "0" * 64
    assert parsed[1]["prev_hash"] == r1["hash"]
    assert parsed[2]["prev_hash"] == r2["hash"]
    assert parsed[2]["hash"] == r3["hash"]
    assert verify_chain(str(log_path)) is True


def test_editing_earlier_line_invalidates_chain(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(str(log_path), run_id=102)
    log.record("step_one", detail="alpha")
    log.record("step_two", detail="beta")
    log.record("step_three", detail="gamma")

    lines = log_path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("alpha", "alphX")
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert verify_chain(str(log_path)) is False


def test_deleting_middle_line_invalidates_chain(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(str(log_path), run_id=103)
    log.record("step_one")
    log.record("step_two")
    log.record("step_three")

    lines = log_path.read_text(encoding="utf-8").splitlines()
    remaining = [lines[0], lines[2]]
    log_path.write_text("\n".join(remaining) + "\n", encoding="utf-8")

    assert verify_chain(str(log_path)) is False


def test_long_string_is_truncated(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(str(log_path), run_id=104)
    long_text = "x" * 600

    entry = log.record("log_output", snippet=long_text)

    assert entry["snippet"] == ("x" * 500) + "...[truncated]"
    assert verify_chain(str(log_path)) is True


def test_secrets_are_redacted_and_absent_from_file(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(str(log_path), run_id=105)
    gh_secret = "ghp_" + ("a" * 30)
    aws_secret = "AKIA" + ("Z" * 16)

    entry = log.record(
        "sanitized_log",
        github_token=f"token={gh_secret}",
        aws_key=f"key={aws_secret}",
    )

    raw_text = log_path.read_text(encoding="utf-8")
    assert gh_secret not in raw_text
    assert aws_secret not in raw_text
    assert entry["github_token"] == "token=[REDACTED]"
    assert entry["aws_key"] == "key=[REDACTED]"
    assert verify_chain(str(log_path)) is True


def test_unwritable_path_raises_audit_error(tmp_path: Path) -> None:
    file_as_parent = tmp_path / "not_a_dir"
    file_as_parent.write_text("blocking file", encoding="utf-8")
    bad_path = file_as_parent / "audit.jsonl"

    with pytest.raises(AuditError):
        log = AuditLog(str(bad_path), run_id=106)
        log.record("should_fail")


def test_two_audit_log_calls_append_without_overwriting(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"

    log1 = AuditLog(str(log_path), run_id=201)
    log1.record("first_event", count=1)

    log2 = AuditLog(str(log_path), run_id=202)
    log2.record("second_event", count=2)

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    records = [json.loads(line) for line in lines]
    assert [r["event"] for r in records] == ["first_event", "second_event"]
    assert [r["seq"] for r in records] == [1, 2]
    assert verify_chain(str(log_path)) is True
