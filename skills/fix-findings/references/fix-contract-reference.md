# Fix-info & fix-contract reference

Every fixable finding in `xgrep scan --json` carries `extra.fix_info`.
It tells you who authors the edit and, for assisted findings, exactly what a valid
fix must achieve.

## `extra.fix_info`

```jsonc
{
  "kind": "deterministic | assisted | advisory",
  "edits": [                       // present for deterministic fixes
    {
      "start_byte": 420,           // span to replace (half-open [start,end))
      "end_byte": 480,
      "replacement": "…",
      "start_line": 18,            // output-only 1-based position of the span,
      "start_column": 5,           //   so renderers (SARIF/LSP) can place the edit
      "end_line": 18,
      "end_column": 41
    }
  ],
  "hint": "…",                     // natural-language guidance (the rule's fix-hint)
  "contract": { … }                // present for assisted fixes (see below)
}
```

- **`kind`** decides the workflow:
  - `deterministic` — apply `edits` directly via `xgrep scan --json … | xgrep fix
    apply` (no authoring). These are xgrep's output and stay byte spans; an
    insertion is the degenerate `start_byte == end_byte`.
  - `assisted` — you author the edit from `contract`; xgrep verifies it.
  - `advisory` — `hint` only; fix by hand (e.g. rotate a secret).

## `extra.fix_info.contract` (assisted only)

```jsonc
{
  "unsafe_region": {
    "start_byte": 380,
    "end_byte": 520,
    "start_line": 16,
    "end_line": 20,
    "function": "getUser"          // enclosing function, when known
  },
  "strategy": "Use a parameterized query with ? placeholders…",
  "acceptance_criteria": [
    "the patched file still parses",
    "the py-sql-injection finding no longer fires on the changed lines",
    "no new equal-or-higher-severity finding appears in the region"
  ]
}
```

- **`unsafe_region`** — the lines you must change, and their enclosing function. Your
  edits should fall within (or tightly around) these lines. Read the code there
  from the file; you don't need its byte offsets.
- **`strategy`** — the natural-language approach (the rule's fix-hint).
- **`acceptance_criteria`** — the mechanical checks the verify/apply harness will
  enforce on your candidate. Satisfy these and the candidate is accepted.

## Supporting evidence on the same result

- `dataflow_trace.taint_source` / `.sink` / `.steps` — where untrusted data enters,
  where it causes harm, and the path between (for taint findings).
- `context.before` / `.after` — surrounding source lines.
- `context.function` / `.callers` / `.callees` — call-graph location.

## The candidate you submit

A candidate names the code it replaces by its text:

```jsonc
{
  "id": "f1",                      // echoed on the outcome, to match it up
  "path": "src/db.py",
  "rule_id": "py-sql-injection",   // the finding the edit must clear
  "edits": [
    { "old": "<the exact code to replace>", "new": "<the code that replaces it>" }
  ]
}
```

`old` is copied from the file as it is now, whitespace included, and must occur in
the file exactly once; `new` replaces it (empty deletes it). xgrep finds `old` and
turns the edit into a byte span itself, and a file with CRLF line endings takes an
edit written with plain newlines.

`old` cannot be empty. To insert code without removing any, set `old` to a line next
to the insertion point and repeat that line in `new` alongside the new code:

```jsonc
{ "old": "import os\n", "new": "import os\nfrom sanitize import clean\n" }
```

Edits by byte offset
(`start_byte`/`end_byte`/`replacement`) still work but are deprecated and removed in
xgrep v1.0.

## The verdict you get back

`xgrep fix candidate verify|apply` prints one `FixOutcome` line per candidate (see
[outcome-reference.md](outcome-reference.md)):

```jsonc
{
  "fingerprint": "f1",             // the candidate's id
  "rule_id": "py-sql-injection",
  "path": "src/db.py",
  "status": "verified",            // "applied" after `fix candidate apply`; "rejected" if it failed
  "reason": "",                    // set when rejected (see remediation-loop.md)
  "detail": "",
  "diff": "--- a/…\n+++ b/…\n…"     // unified-diff preview of the edit
}
```

The MCP `fix_verify` / `fix_apply` tools take one candidate and answer with a
different shape: no `fingerprint` or `status`, but two booleans.

```jsonc
{
  "accepted": true,                // false when rejected; then `reason` is set
  "applied": false,                // true only when `fix_apply` wrote the edit
  "reason": "",                    // same vocabulary as the CLI's `reason`
  "detail": "",
  "diff": "--- a/…\n+++ b/…\n…"
}
```
