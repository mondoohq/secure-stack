# Remediation loop & rejection-reason playbook

The assisted loop is a closed cycle: author → `fix candidate verify` → adjust →
repeat → `fix candidate apply`. xgrep never writes an edit it has not verified, so
you can iterate freely without risk to the file (`fix candidate verify` never
writes; `fix candidate apply` writes only the accepted edit).

## The loop

Built-in rules are the default — no `-f`. Add `-f <rules-path>` to every command
below only when the finding came from a custom rule pack.

```bash
# 1. Scan the file holding the finding, with context.
xgrep scan --json --context 3 src/db.py > /tmp/f.json

# 2. Read /tmp/f.json → extra.fix_info.contract (unsafe_region, strategy,
#    acceptance_criteria) and the dataflow_trace / context evidence.

# 3. Author the edit and verify (never writes). Each edit replaces old, the
#    exact code as it is in the file (it must occur there exactly once), with new:
echo '{"id":"f1","path":"src/db.py","rule_id":"py-sql-injection","edits":[
  {"old":"cur.execute(\"SELECT * FROM users WHERE id=\" + uid)",
   "new":"cur.execute(\"SELECT * FROM users WHERE id=%s\", (uid,))"}
]}' | xgrep fix candidate verify

# 4. If status is rejected, adjust per the reason (below) and re-verify.

# 5. When verified, apply (writes the accepted edit atomically):
echo '{…candidate…}' | xgrep fix candidate apply

# 6. Re-scan to confirm the finding cleared.
xgrep scan --json src/db.py
```

If the installed xgrep has no `fix candidate`, or its `--help` does not mention `old`, it predates text edits: update it (`npm install -g @mondoohq/xgrep`).

## Rejection-reason playbook

When `status` is `rejected`, `reason` tells you exactly what failed:

| `reason` | What it means | Next move |
|---|---|---|
| `span-conflict` | An edit's `old` does not occur in the file, or occurs more than once (`detail` names the lines), or two edits overlap. | Copy `old` from the file again, exactly, whitespace included; add surrounding lines until it occurs once; keep edits disjoint. |
| `parse-error` | The patched file would no longer parse. | Fix the syntax of `new` (brackets, quotes, indentation). Verify the snippet compiles in isolation first. |
| `finding-not-cleared` | The file parses but the targeted rule still fires on a changed line. | Your edit did not remove the vulnerable pattern. Widen or correct it so the sink no longer matches (e.g. actually parameterize the query, not just reformat it). |
| `new-finding-introduced` | The edit cleared the target but introduced an equal-or-higher-severity finding on a changed line. | Inspect the new finding in the `diff`; choose a fix that does not trade one bug for another. |
| `no-change` | The edit nets to no change (`new` equals `old`). | Make `new` actually change the code. |

## Practical tips

- **Never count bytes.** `old` is found in the file as it is when the edit runs,
  so an earlier apply never makes it stale; just keep `old` matching the file.
  Edits by byte offset (`start_byte`/`end_byte`/`replacement`) are deprecated and
  removed in xgrep v1.0.
- **Keep edits tight.** The smallest change that satisfies the
  `acceptance_criteria` is least likely to hit `new-finding-introduced`; give
  `old` just enough context to occur once.
- **Verify before apply, always.** `fix candidate verify` is read-only and returns
  the same verdict `fix candidate apply` will — iterate with it, then apply once.
- **Gate in CI.** `xgrep scan --json <target> | xgrep fix apply --strict` exits
  non-zero if any fix is rejected, so a pipeline can fail loudly instead of
  silently skipping. (`fix verify --strict` gates without writing.)
- **MCP equivalents:** `fix_verify` (read-only) and `fix_apply` (writes the
  accepted edit) take the same `old`/`new` edits and run the identical harness.
