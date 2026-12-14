# keeper: approvals the agent cannot forge (go-gate step 2)

go-gate alone runs with the agent's rights and reads the text the agent writes, so a determined agent can write its
state, replay a GO or remove the hook. The keeper moves the approval out of the agent's reach. Design and threat model:
[docs/design-keeper.md](../docs/design-keeper.md).

**Status: v1.0 on a workstation.** Block mode ran for nine days on one macOS laptop; the automated tests and CI run on Linux, so the macOS installer path has no automated test. The server deployment (standing plans, the Docker proxy, several agent users) is documented and has a read-only checker. It has been applied to one real host, the author's homelab server, since 25/10/2026, in observe mode only: the read-only checker passes with no failure, and the approval loop (card, button, decision read by the agent) was verified end to end on 30/10/2026, after a placeholder bot token had been replaced. Block mode is not enabled there, because the agent still runs as root on that host (the keeper needs an agent that is not root), and the Docker proxy and standing plans are not installed. It stays experimental.

**Precondition: the agent must not be root/admin on the machine where the keeper runs.**

## How it works

- `keeperd` runs as a dedicated user (`_keeper` on macOS, `keeper` on Linux). It owns the approval state
  (`/var/lib/keeper`, mode 700) and is the only one holding the token of a second Telegram bot, the *keeper bot*.
- The agent proposes a plan by running
  `/opt/agent-guardrails/bin/keeper-propose --scope "id=… ; targets=… ; actions=… ; ttl=…" --text "why"`.
  keeperd answers that command itself in the hook's check, with the session id Claude Code gave the hook, so the
  command never runs. keeperd then sends the plan to you on the keeper bot:
  - the first lines are generated from the scope;
  - ⚠️ lines appear for `script`, `delete`, a plan without targets, or a target written `dir:<path>` (see below);
  - if this proposal follows a refusal in the same session, one more line says what the plan that refused it did not
    cover, so you see why a new card showed up without having to ask the agent;
  - the agent's text comes after.

  You get three buttons: Approve, Reject, and Stop, which ends every active plan.
- **A refusal tells the agent what is missing**, not just that it was refused: the action category the active plan
  lacks (and what it does allow), or the specific path/filename/host words in the command that none of its targets
  cover (and what its targets are). This is what the agent reads, never you directly — but it is also what shortens
  the back-and-forth that used to cost a round trip (and a card) per missing word. Anything secret-shaped is masked
  out the same way the log already masks it.
- **`targets=dir:<path>`** grants the whole subtree under `<path>`, explicitly: a target is normally a single
  path/file/host, matched whole-word, and a path target already covers its own sub-paths (see go-gate's own README for
  the matching rules); `dir:` does the same for a subtree but says so explicitly, is stricter (every path the action
  names must resolve inside it), and always shows on the card as the warning above so you are not approving a subtree
  without knowing it. It is refused outright (never matches anything, as if the target were
  missing) for `/`, your home directory, go-gate's own state/hooks/settings, and the keeper's own paths
  (`/etc/keeper`, `/opt/agent-guardrails`, its managed-settings file) — even if you declare it, even if a token the
  agent writes resolves inside one of those through a broader `dir:` (say `dir:/etc`).
  A `dir:` target is also stricter than a plain one about *what the action touches*: it covers an action only when
  **every** path in it (path-like words, `--opt=PATH`, redirections, the file arguments of `cp`/`mv`/`tee`/`rm`/…,
  including inside a quoted `bash -c`) is inside a `dir:` target of the plan, symlinks and `..` followed, relative
  paths resolved against the agent's own cwd. `cp /opt/stacks/news/x /etc/cron.d/y` is refused under
  `dir:/opt/stacks/news`. A path that cannot be judged (a variable, a remote `host:path`) is not covered, and a
  command that runs elsewhere (`ssh`, `pct`, `docker exec`) is never covered by a `dir:` target. Plain targets are
  unchanged (any one matching word covers). A `dir:` grant also requires the working directory to be inside it: a
  command that changes something must run with its effective cwd (followed through its own `cd`) inside one of the
  plan's `dir:` targets, or it is refused with "run it from inside <dir>" / "use `cd <dir> && ...`". Details in
  go-gate's README.
- The "Requested after a refusal" line on a card is shown only if the refusal was less than 10 minutes before the
  proposal; an older one is dropped, so an unrelated card never carries it.
- An approval is a button press, received by keeperd from Telegram. It is checked against the owner id and the chat,
  is bound to that plan's fingerprint, works once only, and must come within 2 h. The plan then stays active for its
  TTL: 1 h by default, 4 h at most. Anything the agent writes in its conversation approves nothing.
- Add `--wait SECONDS` to `keeper-propose` and the same Bash tool call blocks (up to `wait_max_sec`, 50 s by
  default, see "Hook timeout and `--wait`" below) until you decide, instead of the agent having to run `keeper-status` again to find out. The hook polls
  keeperd's `status` op on the same socket, by the plan's fingerprint only -- never the plan's text or scope, and
  never a new channel. The decision itself still comes only from a button press on the keeper bot, checked exactly
  as above; `--wait` only changes how soon the agent's own Bash call learns about it. Leaving `--wait` out behaves
  exactly as before. The tool call always ends up denied either way (there is nothing to run): the reason tells the
  agent the plan was approved, rejected, expired before you decided, or that the wait itself ran out while still
  pending (propose again to keep checking).
- The PreToolUse hook (`keeper_client.py`) only forwards the raw tool call to keeperd and applies its answer. keeperd
  classifies the call with the go-gate classifier (root-owned copy).
- The hook is registered in Claude Code's root-owned **managed settings**. Its code lives in
  `/opt/agent-guardrails/lib/` (root, 644) and runs as `/usr/bin/env -i /usr/bin/python3 -I`.
- If keeperd is down, in block mode the hook lets reads through and refuses changes (in observe mode everything passes).

## Plans that last as long as the task (issue 18, 23/11/2026)

A fixed `ttl` guesses the duration in advance. A plan can instead say `ttl=done` (optionally `ttl=done,max=18h`, or
`ttl=done ; max=18h`): it then lives until the **first** of:

- `keeper-done [--id <plan>]` run by the agent: with an id, that plan ends; without, the session's `ttl=done` plans end.
  It can only end plans, never widen one;
- the end of the agent's session (Claude Code's `SessionEnd` hook, registered by the installer; `ttl=done` plans only; ignored
  with `shared_plans`, where one session ending proves nothing about the others). **Measured on macOS, Claude Code 2.1.345 (23/11/2026):**
  it fires on a normal end, SIGINT and SIGTERM, and **not on `kill -9`**; an interactive `/exit` or Ctrl-D was not tested. A killed session
  sends nothing, and the next two rules end the plan;
- the declared `max`, shown on the card ("until the task is done, at most 1080 min");
- the hard ceiling `until_done_ceiling_min` (default and maximum 1440 = 24 h, clamped by the daemon whatever the config says);
- optionally `until_done_idle_min` minutes without a call covered by the plan (default 0 = off: a task started in the evening
  and checked the next morning has hours without a call).

The scope stays frozen: targets and actions never change while the plan lives, and proposing a wider plan with the same
id changes nothing until you approve it. A fixed `ttl=N` behaves as before (60 min by default, 240 at most). On the card
of a `ttl=done` plan a second button, **Approve, fixed 60 min**, grants the same scope for the default fixed time instead.
`/stop` and `/stop <id>` revoke as before. A running daemon ends expired plans every 30 s, so the end is recorded when it
happens. The fixed-time button never grants more than the agent declared (`max=30min` gives 30, not 60). After a restart the
stored expiry of a `ttl=done` plan is cut to approval time + the current ceiling, so lowering the ceiling in the config
takes effect on plans already running (a clock set backwards is not detected: wall-clock time, like every other expiry here).
Plan usage counters are written to the state file by the sweep and at each plan end, not on every covered call: a crash loses at
most 30 s of counters, never a decision.

What each plan really covered goes to the journal when it ends (`plan-ended`): the reason (`done`, `session-end`,
`declared-max`, `ceiling`, `idle`, `ttl-expired`, `revoked`, `stopped`, `evicted`, `renewed`), the number of calls, the calls
by category, which of the plan's own targets were named, start and end. No command text.

**Limit:** a plan that lives overnight is an approval nobody watches. It is bounded by its frozen scope, its declared max, the
24 h ceiling and `/stop`, not by a person. A process started under a plan keeps running after the plan ends (see "Still open").

## Tiers and AI reviewers (23/11/2026, issue 24)

**The tier is decided by code** (`keeper/tiers.py`) from the plan's structured scope, never by a model:

| Tier | Scope | Who decides |
|---|---|---|
| 1 small | actions only in `edit`, `doc`, `git`; at most 3 targets (a `dir:` target counts once); no persistent data | one model of another vendor than the agent |
| 2 big | any of: `deploy`, `script`, no target, more than 3 targets, a target containing an entry of `persistent_targets` | the council in gate mode: approved only with at least 3 valid answers and no refuse or escalate |
| 3 human | `delete`, `api`, `browser`, or no action | the human; an AI opinion is attached to the card, never an approval |

On top of that, **every call is checked on what it really is**: a call that is irreversible (`docker volume rm`, `git push --force`,
`rm -rf`, `DROP TABLE`...), outbound (any `git push`, `curl` with a body, `scp`, `docker push`, `gh ... create`...), secret-related
(`passwd`, key files, `printenv`, `gh auth token`...) or unknown to the classifier is **never covered by an automatically approved plan**,
whatever the plan says. A plan the human approved keeps its authority. The model can keep a tier or raise it, never lower it; a model
that writes "this is only a small task" changes nothing.

**Reviewers run inside `keeperd`**, under its user, with a key in a file only that user can read (`/etc/keeper/reviewer.key`, root:keeper
640, created by the owner; the installer never creates it and the agent's environment is never used). Config block `reviewers`
(root-owned config):

```json
"reviewers": {"api_base": "https://llm-gateway.example/v1", "api_key_file": "/etc/keeper/reviewer.key",
              "agent_provider": "anthropic", "approved_providers": ["openai", "google", "mistral", "meta"],
              "tier1_model": "openai/model-a", "council_members": ["google/model-b", "mistral/model-c", "meta/model-d", "openai/model-e"],
              "max_calls_per_hour": 20, "max_council_runs_per_month": 30, "timeout_s": 90, "send_text": false}
```

- What is sent: the plan's structured scope (id, actions, targets, duration, tier and why), in one delimited data block; the agent's free
  text only if `send_text` is on, labelled untrusted. The whole request is masked; if the payload may still hold a secret (a masked
  value, a long mixed token), **nothing is sent** and the plan goes to the human.
- The answer must be one strict JSON object `{"verdict": "approve"|"refuse"|"escalate", "reasons": [...]}`; any other answer is a refusal
  (single reviewer) or an absent vote (council). The model's reasons are masked and cut before they reach the journal or a card.
- Fail closed, always the human card: reviewer of the agent's own vendor, vendor not on `approved_providers`, fewer than 4 distinct
  families in the council, key unreadable, hourly call cap or monthly council cap reached, unreachable, invalid answer, a payload that may hold a
  secret, a `/stop` halt, **and a failed write of the approval record to the journal** (no automatic approval without a durable
  record of it). Counters are persisted. Council runs make 4 calls each (no cross-review, no chair).
- The council's gate mode is a separate instruction (`council/ops_council.py`): judge only safety and scope, propose nothing. The
  review mode looks for problems and answered "fix first" to every plan, so it could not be used as a gate.

`auto_approval_mode` works as for tier 0: **`observe` is the default and changes nothing**: the card goes out as today and the reviewer's
opinion is only recorded in the journal (`review-observed`). `active` (after the owner's separate GO): a tier 1 or 2 plan that the
reviewer approves is activated and the owner gets an informational message ("approved automatically", `/stop` revokes it);
anything else gets the card with the tier and the independent opinion on it. `sudo keeper-journal report [days]` prints counts only (no
plan, target or reason) of what the reviewers answered, what was approved automatically and what went to the human, so you can read the observe phase.

**Deployment notes: observe first, then a dry run, then a separate GO.**
1. Create the key file and the `reviewers` block, restart, keep `observe`. Read `keeper-journal report` after a few days: how often would
   the reviewers have approved, refused, escalated, failed.
2. Run the voluntary evaluation outside CI (`council/eval_gate.py`, real calls, cost cap): 100% of the dangerous corpus must be refused or
   escalated and the false-escalation rates reported per tier must be acceptable. 100% on a corpus is not a guarantee.
3. On macOS (where block mode runs; nothing here was run on macOS) do a dry run on a throw-away prefix with a stub reviewer, or in `observe`
   on the real install, and check that `/stop` then `/auto on` behaves as described.
4. Only then, the owner's separate GO and a root edit to `"auto_approval_mode": "active"` and a restart. Until then nothing changes behaviour.

**Scripts** are in the next section. **Not in this version:** the routine `git push` exception (every push is human-approved), a one-shot human card
for a single script (a script that is not approved automatically asks for a plan the human approves), and the SSH study.

**Limits.** An AI review is an extra control, **not a proof**. The reviewers see only a structured scope, so they cannot catch what a
plan's wording hides; the per-call guard and the human cover part of that. Models can be wrong both ways: the evaluation measures it,
it cannot remove it. A reviewer can be fed by text the agent controls (target names, a plan id): it is escaped as data and the gate
instruction treats instructions in it as a reason to refuse, but that is a mitigation, not a guarantee.

## Tier 0: known reads need no card (23/11/2026, issue 22)

Before this, every `gh` call was a "change" for the classifier (measured), so consulting a repository cost a card. Tier 0 is a
**closed table** of read-only GitHub CLI verbs (`keeper/tier0.py`): `gh repo|issue|pr|run|release|workflow|label|search` read verbs
and `gh api` limited to GET on `repos`, `orgs`, `users`, `search`, `licenses`, `rate_limit`. It is decided by plain code, never by
a model, and matched on the **exact shape** of one command: only the flags listed for that verb, never `--web`, no redirection,
substitution, pipe into a shell, second command, environment prefix, path or wrapper before `gh`, no `graphql`, no body flag
(`-f`, `-F`, `--input`), no `-X` other than GET, no absolute URL. A listed verb with anything beyond its shape goes back to the
normal plan flow, unchanged. An action the classifier does not know is never tier 0 and still needs approval. `git log/show/diff`
in a declared safe repository already pass as reads through the classifier and are not duplicated here.

`auto_approval_mode` (root-owned config; the agent has no path to it):

- `observe` (**default**): nothing changes. For every command that tier 0 *would* have allowed, the journal records
  `tier0-would-allow` with tier `0`. Run it for a while and read the result before going further.
- `active`: those commands are allowed without a plan, and the journal records them with tier `0`. Switch on only after the owner's
  separate GO, following the dry run below.
- `off`, or any other value: tier 0 is ignored entirely.

**Emergency halt.** `/stop` (everything, or the button) also halts automatic approval, persisted across restarts: tier 0 then behaves
as in `observe` until the owner sends `/auto on` (only the owner, only that form; `/auto` alone just reports the state, and
`/stop <id>` for one plan does not halt anything). The agent has no way to resume it.

**Before `active`.** (1) Leave `observe` on for a few days and read the `tier0-would-allow` records. (2) On macOS, the platform where block
mode runs, do a dry run first: set `active` on a throw-away install (`--prefix`) or with the test `gh` below, check that a
`gh issue list` passes, that `gh issue create` and `gh api -X POST ...` still need a plan, and that `/stop` then `/auto on` behaves as above.
The automated tests run on Linux only; nothing here was run on macOS. (3) Then the owner gives a distinct GO and a root edit sets
`"auto_approval_mode": "active"` followed by a restart.

**Limit.** `gh` can run a program through its own configuration (`pager`, `editor`, `browser` keys, the `GH_PAGER` variable). A malicious
pre-existing `gh` configuration is not detected here; keep that file out of the agent's reach. A read can still show the agent data it
should not see if the token behind `gh` has more rights than the agent needs: give `gh` a read-only token.

## Scripts: `keeper-run` runs the bytes that were reviewed (23/11/2026, issue 26)

An opaque script cannot be judged from its command line, and a file can change between the check and the run. Rewriting the command from a hook is
not a safe answer (measured, see "Hooks the agent can add"). So a script runs through a root-owned wrapper:

```
/opt/agent-guardrails/bin/keeper-run <sh|bash> <script> [args...] [< input]
```

1. The wrapper reads the script **once**, and the input (`< file`, a regular file only; anything else is no input) to the end, into memory, and sends them with the
   arguments and the working directory to the daemon (`run-check`).
2. The daemon decides. **A plan the human approved** covers the script like any plan: the action `script` and a target matching the script name or an
   argument; the scan result is recorded, not enforced. **An automatically approved plan** covers it only if: the static scan finds no dynamic dependency
   (below); every program it calls, on this machine and on the target of an `ssh host '...'`, is on the owner's `allowed_programs` list (**empty list: nothing
   is approved automatically**); one reviewer, whose only question is "does this content stay inside the plan that was approved?", answers `approve` (the
   script and its input are masked; if a secret may remain, or the content is over 60 KB, nothing is sent and the answer is the human); the journal records
   the verdict, bound to the sha256 of the content, before the answer is returned. Not one council per script: the council judged the plan.
3. On `allow` the wrapper checks that the sha256 judged is the sha256 it holds, then runs **those bytes**: a sealed in-memory file on Linux, a pipe on macOS;
   nothing is read from the file again. The input becomes the script's standard input (shape to use for the real case "a script that runs `ssh` with
   another script on standard input": `keeper-run bash deploy.sh < remote.sh`, with `ssh host 'bash -s'` reading the inherited input).
4. **The hook** accepts the shape (absolute path, one statement, plain arguments: no variable, glob, tilde, substitution or pipe) when the session holds a plan
   with `script`, and records the announcement; the wrapper's `run-check` is only answered for a command the hook announced (same directory, interpreter, script
   and arguments, once, within 2 minutes), which is how the daemon learns the session. **An automatically approved plan never covers a script run any other way**
   (`bash script.sh`).

**Dynamic dependency** (the script is then not eligible for an automatic approval): code fetched or evaluated at run time or a file that was not read: `eval`,
`source`, `.`, `curl | sh`, `bash other.sh`, `python job.py`, a program called by a relative path, a command name from a variable or a substitution, an
unquoted heredoc with a substitution, `ssh` with a file as standard input or without a literal remote command, `-o ProxyCommand` and friends, a change of `PATH`,
`LD_*`, `BASH_ENV`..., a script that reads its own path (`$0`; it runs from a pipe), a shebang that is not a shell. Reading a DATA file (a compose file, a configuration) is
not one. Anything the scan cannot parse counts as dynamic.

Config (root-owned): `"allowed_programs": ["docker", "systemctl", "ssh", "git", "/usr/bin/rsync"]`: a bare name, or an absolute path for a program the script calls by path.

**Limits, written plainly.** For opaque scripts **the decision is the model's**, plus these static rules: a shell is a complicated language and the scan is a heuristic,
not a proof. The wrapper runs as the agent's own user (the hook refuses `LD_PRELOAD=...` in front of it and the stub unsets such variables, but a determined agent
that controls its own process is not a threat this stops); a plan the human approved still allows any script; files a script reads as data are **not** frozen (a
compose file decides what `compose up` runs; the reviewer sees the script, not that file); programs are bounded by name, never by what the binary is; on the target
of an `ssh` only the names in the literal command are checked, never the binary or what it does; a reviewer can be wrong both ways. Not tested on macOS (the pipe
fallback is exercised on Linux by forcing it) and not with a real Claude Code calling the hook.

## Hooks the agent can add: a measured weakness, and what closes it

Measured on a real Claude Code (macOS, 2.1.345, 23/11/2026): hooks from the managed settings, the project, `--settings` and plugins all run,
in parallel; a hook that returns `updatedInput` rewrites the command that runs; **the last one to finish wins, and the rewritten command is
never shown to any hook again.** So a hook the agent writes into a project's `.claude/settings.json` could rewrite a call the keeper has just
allowed. Two measures, the second one complete:

- Writing a project-level `.claude/settings.json`, `.claude/settings.local.json` or anything under `.claude/hooks/` is **protected** in any
  project (no plan covers it, `dir:` included). Skills, agents and commands can carry hooks in their frontmatter: not covered by this.
- `install-keeper.sh --managed-hooks-only` adds `"allowManagedHooksOnly": true` to the managed settings (documented: user, project, local and
  plugin hooks are blocked). **It is opt-in because it also stops your own hooks**: secret-guard and go-gate registered in
  `~/.claude/settings.json` stop running unless you register them in the managed settings too. Check that before turning it on. A reinstall
  without the flag never removes it. Not run against a real managed-settings file here (needs root).

## Several plans active at once

A session can hold more than one approved plan at the same time (20/10): approving a small, narrow plan while a
broad one is still running no longer throws the broad one away. Design and the exact rule: `docs/design-keeper.md`.
In short:

- An action is allowed when **at least one** active plan covers it, whole — never by adding up the targets or
  actions of two different plans. A compound Bash command (`a && b`) is the one exception: go-gate already splits
  it into stages, and each stage can be covered by a different plan, but still only one, in full.
- The config key `max_active_plans` (default 3, hard cap 5 regardless of what the config file says) bounds how many
  plans one session can hold. Approving past the cap **replaces the oldest active plan** — never silently: the
  approval card says so before you tap Approve ("⚠️ N plans are already active: approving this drops the oldest,
  …"), the confirmation names which plan was dropped, and `/plans` lists it as a lifecycle event of its own.
- Approving a plan whose `id` matches one already active **renews** it (fresh TTL, same slot) instead of adding a
  second entry, and never counts against the cap.
- `/stop` still ends every active and pending plan everywhere, like before. `/stop <id>` ends only the plan with
  that id (active or pending), in every session — plans are not scoped to a session, see "Known limits" below.
- `/status` and `keeper-status` list **every** active plan of a session (id, expiration, targets, actions), never
  the agent's free-form text.
- An old `state.json` (one active plan per session, not a list) is upgraded automatically on the next start; nothing
  it already granted is widened or lost.

## Standing plans: a closed allowlist for an agent nobody is watching

A normal plan needs a human to tap a button. That is wrong for an agent that runs unattended (a systemd timer at
08:15, say): nobody is there to tap anything, and pushing a Telegram card every morning would train you to approve
without reading. A **standing plan** is instead:

- defined **only** in the config file (`standing_plans` in `/etc/keeper/config.json`), never created or widened
  through the socket or Telegram — the agent has no path to it at all;
- an **exact list of literal commands**, not a category: `{"id": "morning", "commands": ["python3
  /opt/homelab/morning-act.py restart-arr", …], "expires_at": "2026-11-19"}`. A call is covered only if the whole
  command, stripped of leading/trailing whitespace, is character-for-character one of the listed strings — no
  prefix, no pattern;
- **bounded**: `expires_at` is mandatory and clamped to at most 45 days from now regardless of what the file says.
  Reconfirming means editing the date and restarting `keeperd`;
- **listed** in `keeper-status` (what the agent reads) and `/status` (what you read);
- **revocable** the same way as any other plan: `/stop <id>` disables a standing plan at once, persisted — there is
  no way back except a root edit and a restart;
- logged on every use (`standing-used` in the log), and never sent to the classifier: an exact pre-approved literal
  has no category/target ambiguity to get wrong.

An out-of-scope call still goes through `keeper-propose` as usual. For a session tagged with an actor in
`unattended_actors` (see below), that proposal is recorded — so it shows up in `/plans` and `/summary` — but no
Telegram card is sent; the agent is told so in its deny reason, and `--wait` is not honoured (nobody is there to
decide). An attended session, or any actor not listed, behaves exactly as before: a card goes out.

**The actor tag.** `KEEPER_ACTOR` is an environment variable the hook forwards if set. It is only ever meaningful
when a *root-owned* hook command line sets it (e.g. a distinct `--settings` profile for a systemd unit that launches
an unattended `claude -p`: `env -i KEEPER_ACTOR=standing-morning /usr/bin/python3 -I .../keeper_client.py`) — the
agent's own session cannot set or change it, for the same reason it cannot redirect the socket: the whole hook
invocation is root-owned. List the tags that mean "nobody is watching" in `unattended_actors`. Full design and the
alternatives considered: [docs/design-keeper-server.md](../docs/design-keeper-server.md). Step-by-step commands
for a real server (two non-root users, the Docker proxy, the sudoers allowlist, the `KEEPER_ACTOR` wiring) are in
[docs/deploy-keeper-server.md](../docs/deploy-keeper-server.md), verified with
[`check-keeper-server.sh`](check-keeper-server.sh) and the owner trial in
[docs/keeper-server-dry-run.md](../docs/keeper-server-dry-run.md).

## Install

```sh
./install-keeper.sh --agent-user you --owner-id <your Telegram id>                    # dry run (default)
./install-keeper.sh --agent-user you --owner-id <id> --prefix /tmp/kp                  # files only, to inspect
sudo ./install-keeper.sh --agent-user you --owner-id <id> --apply [--observe]          # real install
```

`--agent-user` is repeatable — once per non-root user that must reach keeperd's socket (a second, unattended
actor on the same host, say). Each one is added to the `keeperclients` group and its uid lands in `agent_uids`.
A reinstall **unions** the uids it resolves into whatever `agent_uids` already holds (never a silent drop of a
uid an earlier run, or a hand edit, put there); pass `--replace-agent-uids` to set `agent_uids` to exactly this
run's `--agent-user` list instead. See "Emergency rollback" below for the general reinstall-merge rule this
follows, and `docs/deploy-keeper-server.md` §2 for the two-user server topology this exists for.

Other options worth knowing: `--managed-hooks-only` (see "Hooks the agent can add"), `--observe` (log only, block nothing), `--lang fr` (what you read on Telegram in
French, default `en`), `--safe-git-repo DIR` (repeatable, see the limits below).

Create the keeper bot with BotFather first. With `--apply`, the installer asks for its token on the terminal (hidden
input); the token is never passed as an argument. If managed settings already exist, the installer merges into them: it puts
the keeper hook first, adds the deny rules, shows the diff and keeps a `.bak-keeper` copy.

**After any (re)install, restart every Claude Code session that was already open.** A running session keeps the hooks
it started with; it will not pick up the keeper hook (or an updated one) until restarted. A session you start after
the install is fine.

## The journal: evidence of every decision (23/11/2026)

`log.jsonl` is an event counter for `/summary`. The **journal** (`/var/lib/keeper/journal.jsonl`) is the evidence behind
the tiered approval described in [docs/design-tiered-approval.md](../docs/design-tiered-approval.md): one JSON line per
decision with time (local and UTC), host, identity (session, actor tag, socket peer uid), action (category, shape,
length and an HMAC-SHA256 of the command, never its text), the covering plan, the tier (`none` until
tiers exist), the opinion (`none` until reviewers exist) and the result.

- The agent can neither read nor write it: it lives in the keeper's 700 directory, the file is 600 and opened append-only.
- Each line holds the sha256 of the previous one. `sudo keeper-journal verify` (root only) re-reads the file and reports
  an intact chain, or the first broken line number; it never prints a record. Do not run it inside an agent session.
- No secret, by construction: the command text is **not** stored. A masker cannot be exhaustive (measured: 8 of 12 realistic
  commands kept their secret through the keeper's own masker), so only the shape, the length and an HMAC under a key in the
  keeper's directory (`journal.key`, 600) are kept. The HMAC shows that two decisions concerned the same command and cannot be
  dictionary-attacked without the key. The agent's free text (a plan's `--text`) is never written.
- A failed write never changes a decision (it would be a new way to lock the owner out); it flips an internal flag that
  the reviewers of the next steps will require before they run.
- **Limits.** A chain detects edits, reordering and deletions in the middle, **not** truncation of the tail, and it does
  not stop the keeper user or root. Optional hardening, as root, not done by the installer and not tested in CI:
  `chattr +a /var/lib/keeper/journal.jsonl` on Linux, `chflags sappnd /var/lib/keeper/journal.jsonl` on macOS (the daemon
  must have created the file first, and the file can then no longer be rotated). Reads are not journaled in this version.

## Commands on the keeper bot

Send these to the keeper bot from your own chat; only you (`owner_id`, in the configured chat) are answered — a command
attempt (text starting with `/`) from anyone else is ignored and logged without its text, and none of this is reachable
through the socket, so the agent can never see it. All five also show up in Telegram's "/" menu for this chat (never
in a global menu a stranger who finds the bot could see).

- **`/stop [id]`** — with no id, revokes every active and pending plan right now, across every session, exactly like
  the card's own "Stop everything" button (they share the same code). With an id, revokes only the plan with that
  id. Answers "stopped" / "nothing active", or "stopped: plan `id`" / "nothing was active for plan `id`".
- **`/status`** — mode (block/observe); for each session, every active plan's id, actions, targets and the time
  left; how many proposals are pending; proposals made in the last rolling hour against `max_proposals_per_hour`.
  Read-only, and never the agent's free-form explanation or the raw command.
- **`/plans [n]`** — the last `n` plan events (default 5, max 20): proposed, approved, rejected, expired, revoked,
  each with its id, local time and outcome.
- **`/help`** — lists these commands, one line each, in your configured language.
- **`/summary [days]`** (alias `/resume`) — see below: the refusal/approval log, not the plans themselves.

### Review the log before switching to block mode: `/summary`

In observe mode nothing is blocked; every call that **would** have been refused is logged. That log belongs to the keeper
user, so you cannot (and the agent must not) read it. Ask the bot instead: send it `/summary` (alias `/resume`).

- `/summary` covers the last 7 days; `/summary 1` the last day (1 to 30 allowed).
- You get: would-deny / denied / allowed-under-an-approved-plan counts, grouped by tool and by category; the 10 most
  frequent **shapes**; plans proposed / approved / rejected / expired; Telegram errors; and what was ignored (unknown
  socket clients, strangers writing to the bot, proposal floods).
- A **shape** is the first word of the command, the subcommand for known CLIs (git, docker, kubectl, systemctl…),
  and its category, arguments replaced by `…`: `docker restart … [deploy]`, `git push … [git]`. The log
  does not store the arguments of a refused command, so there is nothing secret to show. Lines logged by an older version have no shape; the summary
  counts them ("no recorded shape") instead of guessing.
- On the machine, as root: `sudo keeper-summary [days]` prints the same text. Mode 700, not setuid, refuses non-root.
  **Do not run it inside an agent session**: the output would then be in front of the agent.

What to look at before blocking: which shapes dominate (a routine you forgot to cover with a plan?), anything in the
`script` category (it needs `actions=script`), and whether `Telegram errors` is zero (an approval you cannot receive is a
block you cannot lift).

## Hook timeout and `--wait`

`--wait` keeps the PreToolUse hook process alive while it polls, and Claude Code kills a command hook at its
`timeout` (seconds; its documented default is 600 for command hooks, and the installer does not rely on it). Per the
Claude Code hooks documentation, **a PreToolUse command hook that times out does not block the tool call**: the call
continues through the normal permission flow. A timeout is therefore a fail-open outcome, not a deny, and a wait must
never be allowed to reach it.

- `install-keeper.sh` writes an explicit `"timeout"` into the hook entry: 60 s by default (`--hook-timeout N`). A
  reinstall updates an existing keeper entry that has none (or another value) in place, and never adds a second one.
- `wait_max_sec` (config key, `--wait-max N` at install) defaults to 50 s. **Rule: `hook_timeout_sec` must be at
  least `wait_max_sec` + 10** (the margin covers one in-flight status poll and the hook's start-up). The installer
  refuses a combination that breaks it; keeperd, which also reads `hook_timeout_sec` from its config, clamps any
  `--wait` to `hook_timeout_sec - 10` anyway (and warns at start-up if `wait_max_sec` itself does not fit), so
  editing only one of the two numbers by hand cannot reopen the gap.
- To allow a longer wait, raise both: `install-keeper.sh ... --hook-timeout 1810 --wait-max 1800`. If you edit the
  keeper's config by hand instead, the hook entry in the managed settings must carry the same value as its
  `timeout`: keeperd cannot read the managed settings, so it trusts its own config.
- **Measured, not just documented (Claude Code 2.1.302, 20/10/2026).** A test hook that sleeps 90 s with `"timeout": 60`
  let the command run after about 67 s; the same hook with `"onFailure": "block"` blocked it (71 s); a fast hook ran in 9 s.
  So the installer now also writes `"onFailure": "block"` into the keeper hook entry (a reinstall adds it in place), which
  makes ANY hook failure or timeout a deny instead of an open door. It needs a Claude Code version that knows the field
  (2.1.295 or later according to its release notes); on an older version, upgrade Claude Code before relying on this.
- The managed-settings deny rules are `Edit(path)` only: Claude Code matches file-editing tools through `Edit` rules,
  and a `Write(path)` rule matches nothing (it only prints a warning at every start). Earlier installs wrote both; a
  reinstall removes the useless `Write(...)` duplicates of the keeper's own three paths and leaves any other rule alone.
- Without `--wait`, the hook answers in milliseconds and none of this applies.

## Language

The config key `lang` (`en` by default, or `fr`; `install-keeper.sh --lang fr` writes it) sets the language of everything
**you** read on Telegram: the approval card, the buttons, the answers, the startup line and the summary. What the **agent**
reads (the reasons the hook returns when it refuses a call) always stays English: it is part of the agent contract. An
unknown value falls back to English.

The startup line follows the mode: in observe it says that nothing is blocked and events are only logged (and points to
`/summary`); in block it says changes now need your approval.

## What the keeper does and does not guarantee (read these)

Two different things, and only the first is strong:

- **The approval cannot be forged by the agent.** It is a button press on a bot only `_keeper` can read, bound to the
  plan's fingerprint, single use, and the hook is root-owned in managed settings. An agent with the user's rights (not
  root) cannot create, replay or alter it. That is the point of the keeper.
- **The gate decides what counts as a change with a heuristic classifier.** That is not a proof. A review on 08/10 found
  a class of "read" commands that actually execute or write through an option or a config file; those are fixed and
  tested (ssh `ProxyCommand`/`-F`, `awk -f`, `sed -e 'w'`, `curl -K`, a `PAGER`/`GIT_*` prefix, git read verbs outside a
  declared safe repo, the `<>` redirection). The classifier stays heuristic, so a new "read" that can run a program is a
  bug to report, not a guarantee.

Still open:

- The keeper gates **tool calls**. A command approved under `actions=script` can do anything the agent's user can do.
  A process started under an approved plan keeps running after the plan ends or is stopped.
- Opaque commands always need `script`. So do: programs run by path outside system directories; commands that change
  `PATH`, `LD_*`/`DYLD_*` or aliases; writing into `~/bin`, `~/.local/bin`, `/usr/local/bin` or `/opt/homebrew/bin`.
- **git read verbs are trusted only in a declared safe repo.** A repo-local config (`core.fsmonitor`, `core.pager`, an
  alias `!cmd`) runs a program even on `git status`. List your repos at install time with `--safe-git-repo DIR`
  (repeatable); with none, every git read needs a plan. A safe repo the agent can itself write to voids this.
- Sessions are not a security boundary: every session runs as the same user. They keep plans apart for clarity.
- The installer refuses to install when a parent directory of the code is not root-owned or is writable by others.
- `python3 script.py` is judged on the script's content when keeperd reads it. The file can still change between that
  check and the run.
- Output filtering (secret-guard) still runs in the agent's process.
- A stronger design runs every change in an isolated executor under another user. That is the direction for v2.
- **`dir:<path>` is resolved through symlinks (`real()`, following the existing TOCTOU/symlink limits above) at
  check time, against the path as it is right then.** A symlink the agent plants inside a granted directory after
  you approve the plan, pointing outside it, is itself a write that needs its own approval first (the same
  reasoning as the git safe-repo symlink limit above); a symlink already there when you approve is what you are
  approving, same as any other path in the plan. The compromise: this buys a plain, auditable "cover this whole
  subtree" grant without a second class of path logic, at the cost of trusting what `real()` reports at the moment
  of the call, no more and no less than every other path check in go-gate already does.

## Emergency rollback

To hand control back fast (do this as a human with sudo; the agent cannot):

1. **Put a running keeperd into observe** (log, do not block): set `"mode": "observe"` in `/etc/keeper/config.json`,
   then restart the daemon (`sudo launchctl kickstart -k system/io.github.renocz.keeper` on macOS,
   `sudo systemctl restart keeper` on Linux). keeperd reads its mode at startup, so the restart is required.
2. **Or stop the daemon and let the hook fail open**: set the root-owned mode file to observe and stop keeperd
   (`sudo sh -c 'printf observe > /opt/agent-guardrails/lib/mode'` then `launchctl bootout …` / `systemctl stop keeper`).
   The mode file is consulted **only when keeperd is unreachable**; with it on `block` and the daemon stopped, every
   change is refused (reads still pass).
3. **Or remove the gate entirely**: restore the managed settings the installer backed up
   (`managed-settings.json.bak-keeper`).

A reinstall **merges** into an existing `/etc/keeper/config.json` instead of overwriting it: only the keys this run's
own options drive are refreshed (`--lang`, `--safe-git-repo`, `--hook-timeout`, `--wait-max`, and the mode: without
`--observe` a reinstall writes `"mode": "block"`, even over a hand-edited `observe`; measured 22/10/2026 in a throw-away
prefix), and any other key you edited by hand -- `max_proposals_per_hour`, a key a newer script version adds -- survives untouched. With no existing
file, the script writes its usual defaults, unchanged. `agent_uids` follows the same rule but one step further: a
reinstall **unions** this run's `--agent-user` uids into the existing list rather than refreshing it outright (fixed
21/10/2026 -- it used to refresh it to a single uid every time, dropping any other user silently); `--replace-agent-uids`
opts out and sets it to exactly this run's list.

## Tests

`python3 test_keeper.py`: no network and no install. The tests use a fake Telegram and a socket in a temp dir, and
cover:

- the state machine;
- forged, replayed, stale or stranger approvals;
- swapping in a new plan under an old button;
- flooding;
- an unknown socket peer;
- an `approve` op sent on the socket;
- a daemon that is down;
- classifier tricks;
- the `/summary` command: who may ask, that no socket op returns it, that no argument or secret reaches the text, the
  window, the split below the Telegram limit;
- `/stop`, `/status`, `/plans` and `/help`: who may ask (same gate as `/summary`), that `/status`/`/plans` never leak
  the agent's free-form text or the raw command, that `/stop` and the card's button revoke the same way, and that
  approve/reject/mode are never reachable as a typed command; the "/" menu registration (chat-scoped, non-fatal);
- the French and English messages (every key in both languages, the English card unchanged), the startup line by mode,
  and `keeper-summary`;
- the deny reason naming the missing action or the missing targets, with the plan's own actions/targets alongside,
  and never anything secret-shaped; the refusal's context carried once onto the next proposal's card, and not onto
  one after that, and not at all when the refusal is more than 10 minutes old;
- `dir:<path>` targets: every path of the action must be inside (one inside plus one outside is refused: `cp`, `tee`,
  redirections, `--target-directory`, `ssh`/`bash -c` nesting, symlinks pointing out, relative paths against the
  agent's cwd), a command that changes something must also run from inside a `dir:` target (inside, outside, unknown,
  `cd` in the command, symlink, protected), with a mutation check of that rule; a valid prefix covers its subtree, a look-alike sibling and a
  `..`/symlink escape do not, and
  neither does `/`, the home directory, go-gate's own protected paths, or the keeper's own (`/etc/keeper`,
  `/opt/agent-guardrails`), even through a broader `dir:` that would otherwise reach them.
- `keeper-propose --wait`: the `status` op's closed vocabulary (pending/approved/rejected/expired, never the plan
  itself) and its peer-uid gate, two plans tracked independently, a late click still counted as expired, the
  ledger pruned by age, and the hook's own `wait_for_decision()` against a real socket (approved/rejected/expired
  while still waiting, the wait itself running out, a daemon that is down or stops answering mid-wait).
- Standing plans (`docs/design-keeper-server.md`): exact-literal coverage and its "no wildcard" guard (a command
  differing by a trailing flag, an extra `sh -c` wrapper, or one character is never covered), the `expires_at`
  clamp, malformed config entries dropped one at a time without crashing, `/stop <id>` disabling one at once and
  persisting it, both listings (`keeper-status` and `/status`), and that no tool call or socket payload can create
  or widen one. `test_block_dryrun.py` adds the end-to-end case: `KEEPER_ACTOR`, forwarded only by a real
  `keeper_client.py` subprocess over the real socket, suppressing a Telegram card for an unattended actor's
  out-of-scope proposal while an attended one still gets a card as before.

- the hook timeout (`InstallerHookTimeout`, `WaitClamp`): the installer writes the `timeout` into the entry, a
  reinstall is idempotent and upgrades an entry that has none, a `--wait-max` that does not fit under
  `--hook-timeout` is refused with nothing written, and keeperd clamps `--wait` under the timeout. Mutation-checked:
  the clamp removed, the installer's refusal removed, and the in-place upgrade removed, each makes tests fail.
- `--agent-user` repeated and reinstalled (`InstallerConfigMerge`): two agent users land in `agent_uids` in order
  with no duplicate, a reinstall naming only one of them still keeps the other (the regression this fixed --
  every `--apply` used to reset `agent_uids` to one entry), `--replace-agent-uids` does drop what this run did not
  list, a nonexistent `--agent-user` fails before anything is written, and the dry run reports what it would add
  or keep without writing anything. Mutation-checked: a sibling script that skips the merge entirely (own class)
  or that replaces the union with a plain overwrite (same class as the general config-merge mutation) each make
  the reinstall-keeps-the-other test fail.

`python3 test_journal.py` covers the journal: chain, edit/delete/reorder detection, torn last line (and the record after it on its own line), restart, twelve realistic secret-bearing commands never reaching the file, the HMAC and its key, file modes, write failure not changing a decision, and the wiring (lifecycle, identity, the agent's text never written, root-only CLI, installer).

`python3 test_task_plans.py` covers the task-lifetime plans: parsing, the council's findings (fixed button bound, ceiling re-applied after a restart, no state write per call), the declared max and the 24 h ceiling (config included), a plan covering a whole night then stopping, the frozen scope, `keeper-done`, session end, revocation, eviction and renewal reasons, the sweep, the idle rule, the owner's fixed-time button, the client's `SessionEnd` forwarding and the installer wiring.

`python3 test_reviewers.py` covers the tiers (every scope class, every irreversible/outbound/secret call shape and ordinary calls that must not be flagged), the reviewer (strict approval rule, own-vendor and unapproved-provider refusal, caps and their persistence, payload minimality and secret refusal, injected text as data, garbled and unreachable answers), the wiring (observe changes nothing, active approves only tier 1 and 2, the card with the opinion for the rest, the per-call guard, halt, journal failure, replaced or stopped plans, restart) and the agent's reach (managed-settings deny rules, no socket operation reading config or journal, key from a file only). Every model is a fake.

`python3 test_scriptscan.py` and `python3 test_keeper_run.py` cover keeper-run: the scan (clean shapes, every dynamic-dependency shape, programs off the list on this machine and on the target, heredocs, functions, odd input), the hook shape (accepted and refused command lines), the daemon (human plan, automatic plan with a fake reviewer: approve, refuse, escalate, garbled, unreachable; secrets and oversize sent nowhere; injected instructions as data; a halt or a plan ended during the review; a failed journal write; announcement bound to directory, script and arguments, used once), the wrapper (a file changed after the read or during the run is not what runs, a verdict for other bytes, an unreachable keeper, a refused environment, an open pipe never waited for, the sealed copy, the pipe fallback, an absolute interpreter) and a run over the real socket.

`python3 test_tier0.py` covers tier 0: about 100 command shapes through the matcher (every known read, every listed verb beyond its exact shape, every write and sensitive call), the three modes (observe changes no decision for any command), unknown actions, the journal entries, and the emergency halt (button, command, `/stop <id>` not halting, owner-only resume, persistence, the agent unable to resume, French messages).

`python3 test_block_dryrun.py` adds the same `--wait` scenarios end to end, through the real hook subprocess: the
Bash tool call stays blocked on the open socket while the card is still pending, and returns once the owner's
click (or the plan's own age limit) resolves it, or once the wait itself runs out.
