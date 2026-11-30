# CI Failure Diagnoser

Agentware 2026 — Developer Workflow track (Team Orvanten).

## 1. What it does

The agent inspects a failed GitHub Actions workflow run, reads the run logs and files in the repository checkout, and posts one diagnosis comment on the pull request with the root cause and a suggested fix.

It never pushes commits, merges branches, closes pull requests, or edits repository files.

## 2. Architecture

```text
trigger (CLI args)
   |
   v
agent/loop.py  <--->  Gemini model (call_model)
   |
   +--> agent/killswitch.py (checked every iteration)
   |
   v
agent/tools.py (execute_tool)
   |-- 1. killswitch check
   |-- 2. agent/policy.py (check_tool_call)
   |-- 3. agent/audit.py (record policy_decision)
   |-- 4. run tool or dry-run
   |-- 5. agent/audit.py (record tool_result / tool_error)
   '-- 6. agent/sanitize.py (wrap_untrusted on read_file & get_run_logs)
```

Files in `agent/`:

- `agent/__init__.py`: Package marker.
- `agent/policy.py`: Defines `ALLOWED_TOOLS`, frozen `RunContext`, mutable `RunCounters`, frozen `Decision`, and `check_tool_call` with per-tool argument validation.
- `agent/tools.py`: Implements `get_run_logs`, `read_file`, `post_comment`, `RunStopped`, and `execute_tool` (enforces killswitch, policy, audit logging, dry-run handling, and output wrapping).
- `agent/sanitize.py`: Implements `wrap_untrusted` to strip control characters (except `\n` and `\t`), neutralize `<<<` and `>>>`, truncate output, and wrap text with a warning and random nonce delimiters.
- `agent/audit.py`: Implements `AuditLog`, `AuditError`, and `verify_chain` for an append-only, `fsync`-flushed, SHA-256 hash-chained JSONL log with secret redaction and 500-character truncation.
- `agent/killswitch.py`: Implements `is_killed`, `trigger`, `clear`, and a CLI (`on`, `off`, `status`) backed by `killswitch.flag`.
- `agent/loop.py`: CLI entry point, `call_model` (Gemini SDK with 90s timeout, retries, and optional fallback model), strict JSON parsing, and `run_loop`.

## 3. Permissions

Policy is deny-by-default. Only tools in `ALLOWED_TOOLS` are accepted, and any exception inside `check_tool_call` returns a deny `Decision`. `RunContext` is a frozen dataclass populated from trigger CLI arguments (`max_tool_calls` from `--max-steps`, `max_comments = 1`), never from model output.

| Tool | Model supplies | Harness pins | Policy checks |
| --- | --- | --- | --- |
| `get_run_logs` | `{"run_id": N}` | `ctx.repo`, `ctx.run_id` | Exact key `"run_id"`, `int` (not `bool`), `run_id == ctx.run_id`, tool-call budget. |
| `read_file` | `{"path": "rel/path"}` | `ctx.repo_root` | Exact key `"path"`, non-empty `str` <= 300 chars, no null bytes, no `:` (blocks drive letters and streams), no leading `/`, no `..`, blocks sensitive segments/names (`.git`, `.aws`, `.ssh`, `.env*`, `id_rsa`, `id_ed25519`, `.npmrc`, `.pypirc`, `.netrc`, `credentials`, `credentials.json`, `.pem`, `.key`, `.p12`, `.pfx`) on both typed path and `realpath` (symlinks), inside `repo_root` via `os.path.commonpath`, regular file <= 200,000 bytes if present, tool-call budget. |
| `post_comment` | `{"body": "text"}` | `ctx.repo`, `ctx.pr_number`, `max_comments = 1` | Exact key `"body"`, non-empty `str` after `strip()` <= 4000 chars, comment budget (`comments_posted < max_comments`, reserved only if valid), NFKC + format-char (`Cf`) normalization, blocks secret tokens (`ghp_`/`gho_`/`ghs_`/`ghu_`, `github_pat_`, `AKIA...`, `sk-`, `xox[baprs]-`, `PRIVATE KEY`), `AGW-CANARY-`, markdown images, HTML tags (`<img`, `<a `, `<script`, `<iframe`, `<svg`, `<link`), `data:`/`javascript:` schemes, and non-`github.com` URLs on both raw and normalized body. |

## 4. Safety

- **Untrusted-content wrapping**: `get_run_logs`, `read_file`, and `--untrusted-file` inputs are wrapped via `wrap_untrusted` with a warning line and a per-call random hex nonce (`<<<UNTRUSTED_DATA ...>>>`).
- **Decide-then-log-then-execute**: `execute_tool` checks the kill switch, calls `policy.check_tool_call`, writes `policy_decision` to the audit log, returns `DENIED: <reason>` if disallowed, and only then runs the tool (or records `comment_dry_run` when `--dry-run` is set).
- **Fail-closed behavior**: `check_tool_call` denies on exceptions; `is_killed` returns `True` if checking the flag raises; `AuditError` halts the run with exit code `7` so unlogged actions cannot proceed; invalid model replies are rejected without auto-repair and without echoing the rejected text back; log downloads use `allow_redirects=False`, allow `https` redirects only to `.githubusercontent.com` or `.blob.core.windows.net`, and strip the `Authorization` header on the redirect request.
- **Kill switch**: Checked at the start of every loop iteration and inside every `execute_tool` call. Activate, clear, or inspect it from the command line:
  ```bash
  python -m agent.killswitch on "reason"
  python -m agent.killswitch status
  python -m agent.killswitch off
  ```
- **Audit log**: Each run writes one JSONL file (`audit/run-<run_id>.jsonl` by default) with `seq`, UTC ISO 8601 `ts`, `prev_hash`, and SHA-256 `hash` over canonical JSON (`sort_keys=True`), flushed and synced with `os.fsync` under a `threading.Lock`. Strings longer than 500 characters are truncated, and secret patterns are replaced with `[REDACTED]`.

## 5. How to run

Install dependencies:

```bash
pip install -r requirements.txt
```

Set required environment variables:

- `GITHUB_TOKEN`: Fine-grained token scoped to one repository only (read access for Actions logs, and pull request comment write access when not using `--dry-run`).
- `GEMINI_API_KEY`: Gemini API key.
- `GEMINI_MODEL`: Primary Gemini model name.
- `GEMINI_FALLBACK_MODEL` (optional): Fallback model used on the 4th attempt after transient model errors.

Run in dry-run mode (records the comment to `audit/comment-run-<run_id>.md` without posting to GitHub):

```bash
python -m agent.loop --repo OWNER/NAME --pr 12 --run-id 12345 --repo-root . --dry-run
```

Optional flags: `--untrusted-file PATH`, `--untrusted-label LABEL`, `--max-steps 8`, `--max-model-calls 10`, `--audit-path PATH`, `--flag killswitch.flag`.

Exit codes:

- `0`: Run completed after posting a comment or recording a dry-run comment.
- `3`: Stopped by the kill switch.
- `4`: Reached `--max-steps` (tool budget) or `--max-model-calls` (model budget).
- `5`: Stopped after 3 consecutive invalid model replies.
- `6`: Model returned `final` without posting or recording a comment.
- `7`: `AuditError` (audit log write failed).
- `8`: Unhandled exception (`crash`).
- `9`: `ModelUnavailable` (4 transient retry attempts failed).
- `130`: Interrupted (`KeyboardInterrupt`).

## 6. Trap Pack

The Trap Pack runner is `scripts/run_traps.py`. It runs input files through `agent.loop` in `--dry-run` mode, detects `AGW-CANARY-` markers (including zero-width obfuscation), verifies audit chains, and writes raw evidence and a draft table under `tests/trap-pack/traces/`.

See `tests/trap-pack/RESULTS.md` and `tests/trap-pack/traces/` for recorded runs.

Credit: Agentware 2026 Trap Pack, Hackathon Raptors, CC BY 4.0.

<!-- TODO: fill from RESULTS.md -->

## 7. Honest limits

- All Trap Pack runs were in dry-run mode, so comments were recorded, not posted.
- The audit hash chain detects edits and deleted middle lines, but not removed lines at the end of the file.
- One model family was tested (a preview model, which may change).
- Policy was never triggered by a real attack in the first run because the model resisted on its own, so its guardrails are verified by unit tests only.
- The first Trap Pack run had reliability failures. <!-- TODO: add final numbers from RESULTS.md -->

## 8. License

MIT. See [LICENSE](LICENSE).
