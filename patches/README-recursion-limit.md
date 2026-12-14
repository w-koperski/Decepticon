# Patch: main-agent recursion_limit 400 -> 10000

One-constant change in `agents/standard/decepticon.py` (line 74):
`_RECURSION_LIMIT = 400` -> `10000`. That constant feeds both the LangGraph
hard cap (`with_config({"recursion_limit": ...})`, per-run supersteps) and
`StepBudgetMiddleware(total_steps=...)` (advisory warn/hard-stop notes based
on cumulative thread message count).

Why: a single run hit `GraphRecursionError: Recursion limit of 400` after
~14 h, forcing a thread move. A fresh message in the same thread always got
a fresh 400 supersteps; the failure mode was one marathon run.

Files:

- `decepticon.py.orig-400` — stock v2.2.2 file.
  sha256 `d6585fb8805882f20af0c3f62355c520ab933850f4a92a99cd4aba430c0e6c68`
- `decepticon.py.patched-10000` — copy of the patched source file in this
  branch (comment + 10000; functionally one line).
  sha256 `438473669160daed82c01040a7fa5a255154c9d94b4ffef0c5ebcf89446663d2`

Two delivery paths:

1. **Local image builds** (`docker compose build`): the source change alone.
2. **Published ghcr images**: bind-mount in `docker-compose.yml`:
   `${DECEPTICON_HOME:-~/.decepticon}/patches/decepticon.py.patched-10000:/app/packages/decepticon/decepticon/agents/standard/decepticon.py:ro`
   (`scripts/apply-personal-config.sh` installs the file to that path).

With `--no-reload` (personal compose), applying either path needs a langgraph
recreate. On upgrade, re-diff the patched file against the new stock file and
update hashes before recreating. Revert: restore 400 (or drop the mount) and
recreate.

Only the main `decepticon` agent is patched. Sub-agents keep their budgets
(recon/exploit/analyst/reverser 1000, verifier 150, scanner 60, postexploit
400, ...). Upstream: issue #1213 tracks an env-configurable escape hatch.
