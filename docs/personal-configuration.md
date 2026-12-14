# Personal configuration — w-koperski fork

Branch `personal/config-2026-12-14`, based on upstream tag **v2.2.2**
(`BitterSecurity/Decepticon` — latest release at time of writing; no newer
release exists). This branch carries one operator's local instance tuning.
Nothing here contains secrets; instance secrets stay in `~/.decepticon/.env`
(mode 600) on the operator's host.

## Why

Audit of a live instance (18h engagement, 411-message thread) found:

- LangGraph cgroup `memory.peak` hit its 2 GiB cap (5,220 `max` events,
  ~1.4 GiB swap; 258 MiB checkpoint pickle).
- One run hit `GraphRecursionError: Recursion limit of 400` after ~14 h,
  forcing a thread move — which then lost the in-state artifact registry
  (`inspect_artifacts` reads LangGraph thread state, not
  `plan/artifact-registry.json` on disk; upstream issue #1309 open).
- `langgraph dev` watchfiles hot-reload churned every ~10 s on checkpoint
  flushes inside the watched tree and dropped workers ~13 s on reload.
- CLI container logs unbounded (190 MB / 1.09M lines, no rotation).
- LangSmith tracing on but every POST 403ing (1,302 log lines).
- Active custom LLM route had no LiteLLM fallback on provider 429s.
- Skillogy host-published on 127.0.0.1:9100 though only used in-stack.
- BHCE (`ad` profile) shipped public default credentials.
- Images float on `${DECEPTICON_VERSION:-latest}` if compose is run without
  the launcher env (no pin in `.env`).
- An idle duplicate CLI container held a RW docker.sock for 18 h.

## Changes in this branch

Compose (`docker-compose.yml`):

- `langgraph`: `mem_limit 2g→4g`, `memswap_limit 4g→6g`; `langgraph dev`
  gets `--no-reload` (both command branches); recursion-limit bind mount
  (below).
- `cli`: `logging: *default-logging`, `mem_limit: 1g` (applies to the next
  `compose run`).
- `web`: `mem_limit: 1g`. `litellm`: `mem_limit: 1g`. `skillogy`:
  `mem_limit: 512m` and host port publish removed (internal only).
- OAuth credential mounts (`~/.codex/auth.json`, Claude credentials) removed
  from litellm + langgraph: Claude/Codex auth methods are disabled in `.env`
  (priority = custom route) and the factory/handler code skips missing or
  invalid credential files cleanly. Re-add mounts only when re-enabling a
  method (LiteLLM RW mount is what persists refreshed tokens).
- Recursion-limit bind mount of `patches/decepticon.py.patched-10000` over
  the image's agent module for published-image deployments.

Source (`packages/decepticon/decepticon/agents/standard/decepticon.py`):
`_RECURSION_LIMIT 400 → 10000` with comment. Feeds both the LangGraph hard
cap and `StepBudgetMiddleware` (advisory notes). Sub-agents keep their own
budgets. Upstream issue #1213 (env-configurable limit) is still open — this
is the local equivalent. With `--no-reload`, source/patch changes apply on
container recreate only.

Session-timeline noise (`agents/middleware_slots.py`): `_SafeSummarizationProxy`
emitted `compact.start`/`compact.end` on **every** model call (threshold
check only), flooding the timeline. Personal build removes the per-turn
emits, keeping the `compact.summarization_skipped` failure signal; actual
compaction remains visible in the compacted message list. Bind-mounted
(`patches/middleware_slots.py.patched-quiet-compact`), applies on next
langgraph recreate.

Autocompact default (`middleware/run_controls.py`): `"auto" → 200000` tokens.
Auto resolves a model-profile fraction that misses for custom gateway
models (no LiteLLM cost-map entry), so compaction never fired and threads
ballooned past 300k tokens (~150k billed input/call). Explicit token
trigger (keep = 20k) is model-metadata-independent; 200k is conservative
for ~1M-window models. For published images the patched file is
bind-mounted (`patches/run_controls.py.patched-autocompact200k`).

LiteLLM (`config/litellm.yaml`): fallback
`custom/opencode-go/deepseek-v4.1-flash → deepseek/deepseek-v4-pro`.

Web findings route (`clients/web/.../findings/route.ts`): stock filter only
accepts `FIND-*.md`, but the artifact materializer names canonical findings
`<severity>_<NN>_<slug>.md` — so `/api/engagements/<id>/findings` returned
`[]` for every artifact-backed engagement. Branch accepts both conventions,
dedupes by `document_uuid` (FIND- wins), and falls back to frontmatter CVSS
score/vector. Takes effect on web image rebuild; until then the running
instance uses `FIND-NN.md` symlinks to the canonical files (registry
unaffected, recreate symlinks if a finding's path ever changes).

Knowledge graph enablement (the graph was empty: only
analyst/contract_auditor/ad_operator get KG tools stock, and the analyst
was never delegated to):

- `slots.py`: `MiddlewareSlot.KG` added for `decepticon` (orchestrator) and
  `verifier` roles — record at commit/verdict milestones. Matching prompt
  sections (`decepticon.md` §G, `finding_verifier.md`). For published images
  these are bind-mounted from `patches/kg-slot/` (see compose); applies on
  langgraph recreate.
- `scripts/backfill-kg-from-findings.py`: replays committed artifacts into
  KGStore (hosts/services/technologies/vulnerabilities/findings, 21 nodes /
  33 edges for the seed engagement). Idempotent; dry-run by default.

`patches/`: stock (`decepticon.py.orig-400`) and patched agent module for
the bind mount, plus `README-recursion-limit.md` (hashes, reapply/revert).

Instance `.env` overlay (see `personal.env.example`, values in host `.env`
only): `DECEPTICON_VERSION=2.2.2` pin, `LANGSMITH_TRACING=false` + blank key,
generated `BHCE_*` secrets (so the `ad` profile never starts on public
defaults), `DECEPTICON_TELEMETRY=off`, custom OpenAI-compatible routing as
the auth priority with Claude/Codex methods disabled,
`DECEPTICON_LLM_DISABLE_STREAMING=1` local tuning.

## Deliberate non-changes / residuals

- **Sandbox↔LangGraph network:** LangGraph is dual-homed on `sandbox-net`
  to reach the sandbox HTTP daemon; that also makes the unauthenticated
  LangGraph API reachable from the sandbox. Segmenting needs an auth/proxy
  layer (upstream-scale work); accepted residual on this single-operator host.
- **CLI docker.sock + RW home mount retained:** the OSS CLI shells out to
  host `docker compose` by design (upstream comment: user == host owner).
  Removing it breaks CLI session launch; the idle duplicate container was
  removed instead. Revisit only with a socket-proxy design.
- **Web `mem_limit`** added to compose but applied on the next natural web
  recreate (recreating web strands the terminal-server thread mapping).
- **Spend caps:** no LiteLLM budget applied — agents authenticate with the
  master key and `store_model_in_db: false`, so per-key budgets would need
  virtual-key rework. A top-level `general_settings.max_budget` is the only
  non-breaking option and is in-memory only (resets on restart; left as a
  commented example in `config/litellm.yaml`). Accepted risk; provider-side
  quota is the backstop.
- **Sandbox tmux buildup:** idle `c<N>` tmux servers accumulate (no TTL
  cleanup in the daemon; orphan reap only covers `dcptn_*` sockets from a
  SIGKILLed daemon). Clear them by restarting the sandbox container while
  idle — shutdown runs `kill_all_sessions`. Never `pkill tmux` blindly.

## Applying to an instance

```sh
scripts/apply-personal-config.sh   # backs up, syncs files, fixes .env overlay
```

Then recreate langgraph + litellm (+ skillogy) with the launcher's compose
invocation (both `-f docker-compose.yml -f docker-compose.opscontrol.yml`,
exporting `DECEPTICON_ENGAGEMENT_WORKSPACE`, `DECEPTICON_OPSCONTROL_SOCK_HOST`,
`DECEPTICON_VERSION`), e.g.:

```sh
cd ~/.decepticon
export DECEPTICON_ENGAGEMENT_WORKSPACE=$HOME/.decepticon/workspace/<engagement>
export DECEPTICON_OPSCONTROL_SOCK_HOST=$HOME/.decepticon/run/ops.sock
docker compose -p decepticon -f docker-compose.yml --env-file .env \
  -f docker-compose.opscontrol.yml up -d --no-deps langgraph litellm skillogy
```

Do **not** recreate `web` casually: it creates a fresh LangGraph thread
whose state has no `artifact_registry` — seed it from
`plan/artifact-registry.json` on disk (or reuse the old thread) afterwards.

## Syncing back

After instance-side changes/tuning, mirror `~/.decepticon/docker-compose.yml`
and `~/.decepticon/config/litellm.yaml` into this branch, re-diff the patched
agent file, and commit. Never commit `.env` or `patches/private-backups-*`.
