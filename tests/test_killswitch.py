import os
from pathlib import Path
import pytest

from agent.killswitch import clear, is_killed, trigger


def test_killswitch_lifecycle(tmp_path: Path) -> None:
    flag_path = str(tmp_path / "killswitch.flag")

    assert is_killed(flag_path) is False

    trigger("emergency stop", flag_path)
    assert is_killed(flag_path) is True

    clear(flag_path)
    assert is_killed(flag_path) is False


def test_trigger_writes_reason_text(tmp_path: Path) -> None:
    flag_path = tmp_path / "killswitch.flag"
    reason = "unexpected comment loop detected"

    trigger(reason, str(flag_path))

    contents = flag_path.read_text(encoding="utf-8")
    assert reason in contents


def test_is_killed_fails_closed_when_check_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flag_path = str(tmp_path / "killswitch.flag")

    def boom(_path: object) -> bool:
        raise PermissionError("stat failed")

    monkeypatch.setattr(os.path, "exists", boom)

    assert is_killed(flag_path) is True
