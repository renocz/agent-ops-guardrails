#!/bin/bash
# install-keeper.sh: install keeperd, its hook and the managed settings (design: docs/design-keeper.md).
#
#   ./install-keeper.sh --agent-user you --owner-id 12345               dry run: prints what it would do (default)
#   ./install-keeper.sh --agent-user you --owner-id 12345 --prefix /tmp/k   writes the files under /tmp/k, no users,
#                                                                       no service, no chown (to inspect the result)
#   sudo ./install-keeper.sh --agent-user you --owner-id 12345 --apply      really installs (needs root)
#
# Options: --agent-user is repeatable (one per non-root user that must reach keeperd's socket, e.g. a second,
# unattended actor on the same host — see docs/deploy-keeper-server.md §2.2); a reinstall MERGES the uids it
# resolves into any agent_uids already in /etc/keeper/config.json (union, never a silent drop of an existing uid).
# --replace-agent-uids makes a reinstall set agent_uids to exactly this run's --agent-user list instead of merging.
# --chat-id N (default: the owner id); --observe (log only, do not block); --lang en|fr (language of what the
# human reads on Telegram, default en; what the agent reads stays English); --safe-git-repo DIR (repeatable: a repo
# where a git read verb is trusted; without any, every git read needs a plan — see K6 in docs/design-keeper.md).
# The hook entry also gets "onFailure": "block" (measured 20/10/2026: without it a timed-out PreToolUse hook lets the call run).
# --hook-timeout N (default 60) is the "timeout" written into the hook entry; --wait-max N (default 50) caps
# keeper-propose --wait. Rule: hook timeout >= wait-max + 10 (a hook killed by its timeout does NOT block the call).
# The keeper bot's token is never passed on the command line: with --apply, the script asks for it on the terminal
# (hidden input) if /etc/keeper/bot.token does not exist yet.
# Precondition: the agent user is not root and cannot sudo without a password it does not have.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
MODE=dry PREFIX="" OWNER="" CHAT="" GATE_MODE=block UI_LANG=en
AGENTS=() REPLACE_AGENT_UIDS=0 MANAGED_HOOKS_ONLY=0
HOOK_TIMEOUT=60 WAIT_MAX=50   # hook timeout must be >= WAIT_MAX + HOOK_MARGIN (keeperd.py's HOOK_TIMEOUT_MARGIN_SEC)
HOOK_MARGIN=10
SAFE_REPOS=()                 # K6: repos where a git read verb is trusted (empty = every git read needs a plan)
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) MODE=apply ;;
    --prefix) MODE=prefix; PREFIX="${2%/}"; shift ;;
    --agent-user) AGENTS+=("$2"); shift ;;          # repeatable: one per non-root user that must reach the socket
    --managed-hooks-only) MANAGED_HOOKS_ONLY=1 ;;    # add "allowManagedHooksOnly": only managed hooks run (see the README: the user's own hooks stop too)
    --replace-agent-uids) REPLACE_AGENT_UIDS=1 ;;   # reinstall: set agent_uids to exactly this run's list (default: merge)
    --owner-id) OWNER="$2"; shift ;;
    --chat-id) CHAT="$2"; shift ;;
    --safe-git-repo) SAFE_REPOS+=("$2"); shift ;;       # repeatable; absolute path to a repo the agent cannot tamper with
    --observe) GATE_MODE=observe ;;
    --lang) UI_LANG="$2"; shift ;;
    --hook-timeout) HOOK_TIMEOUT="$2"; shift ;;      # seconds Claude Code lets the keeper hook run (written into the hook entry)
    --wait-max) WAIT_MAX="$2"; shift ;;              # longest keeper-propose --wait, seconds (config key wait_max_sec)
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
[ ${#AGENTS[@]} -gt 0 ] && [ -n "$OWNER" ] || { echo "need --agent-user and --owner-id" >&2; exit 2; }
[[ "$OWNER" =~ ^[0-9]+$ ]] || { echo "--owner-id must be a Telegram numeric id" >&2; exit 2; }
CHAT="${CHAT:-$OWNER}"
[[ "$HOOK_TIMEOUT" =~ ^[0-9]{1,5}$ && "$WAIT_MAX" =~ ^[0-9]{1,5}$ ]] || { echo "--hook-timeout and --wait-max must be whole seconds" >&2; exit 2; }
[ "$HOOK_TIMEOUT" -ge 1 ] || { echo "--hook-timeout must be at least 1" >&2; exit 2; }
[ $((WAIT_MAX + HOOK_MARGIN)) -le "$HOOK_TIMEOUT" ] || { echo "refusing: --hook-timeout ($HOOK_TIMEOUT) must be at least --wait-max ($WAIT_MAX) + $HOOK_MARGIN: a hook killed by its timeout does not block the tool call" >&2; exit 2; }
case "$UI_LANG" in en|fr) ;; *) echo "--lang must be en or fr" >&2; exit 2 ;; esac
# Every --agent-user is checked (not root, exists) before anything is written. AGENT_UIDS is the de-duplicated
# list of their uids, in the order first seen (owner review, 20/10: a reinstall must union this into any existing
# agent_uids, never reduce it -- see section 3 below -- so duplicates here must not inflate or reorder that list).
AGENT_UIDS=()
for AGENT in "${AGENTS[@]}"; do
  [ "$AGENT" != root ] || { echo "refusing: the agent must not be root (see the design's precondition)" >&2; exit 2; }
  id "$AGENT" >/dev/null 2>&1 || { echo "no such user: $AGENT" >&2; exit 2; }
done
for AGENT in "${AGENTS[@]}"; do
  u=$(id -u "$AGENT")
  dup=0
  for seen in ${AGENT_UIDS[@]+"${AGENT_UIDS[@]}"}; do [ "$seen" = "$u" ] && { dup=1; break; }; done
  [ "$dup" = 1 ] || AGENT_UIDS+=("$u")
done
# The primary (first) --agent-user is the interactive one whose $HOME the classifier protects (go-gate's own
# "~/.claude/settings.json etc are the agent's" rule, see keeperd.py's load_gate): a second --agent-user (say, an
# unattended update timer's own account) does not get its own agent_home -- there is only one in the config.
AGENT_HOME=$(/usr/bin/python3 -c 'import pwd, sys; print(pwd.getpwnam(sys.argv[1]).pw_dir)' "${AGENTS[0]}")

OS=$(uname -s)
if [ "$OS" = Darwin ]; then
  KUSER=_keeper; GROUP=keeperclients; ROOTGRP=wheel
  RUN_DIR=/opt/agent-guardrails/run
  MANAGED="/Library/Application Support/ClaudeCode/managed-settings.json"
  SERVICE=/Library/LaunchDaemons/io.github.renocz.keeper.plist
else
  KUSER=keeper; GROUP=keeperclients; ROOTGRP=root
  RUN_DIR=/run/keeper
  MANAGED=/etc/claude-code/managed-settings.json
  SERVICE=/etc/systemd/system/keeper.service
fi
BASE=/opt/agent-guardrails            # not /usr/local: Homebrew on Intel Macs gives it to the user (council 08/10)
LIB=$BASE/lib BIN=$BASE/bin
PY=/usr/bin/python3
HOOK_CMD="/usr/bin/env -i $PY -I $LIB/keeper_client.py"

run() {                       # dry: print; prefix: skip (only file writes happen); apply: run
  case "$MODE" in
    dry) printf '  would run: %s\n' "$*" ;;
    prefix) printf '  skipped (prefix mode): %s\n' "$*" ;;
    apply) "$@" ;;
  esac
}
put() {                       # put <dest> <mode> <owner:group> <source-file>
  local dest="$1" mode="$2" own="$3" src="$4"
  case "$MODE" in
    dry) printf '  would write: %s (%s %s)\n' "$dest" "$mode" "$own" ;;
    prefix) mkdir -p "$(dirname "$PREFIX$dest")"; install -m "$mode" "$src" "$PREFIX$dest"
            printf '  wrote: %s%s\n' "$PREFIX" "$dest" ;;
    apply) mkdir -p "$(dirname "$dest")"; install -m "$mode" -o "${own%%:*}" -g "${own##*:}" "$src" "$dest"
           printf '  installed: %s\n' "$dest" ;;
  esac
}
mkd() {                       # mkd <dir> <mode> <owner:group>
  case "$MODE" in
    dry) printf '  would create: %s/ (%s %s)\n' "$1" "$2" "$3" ;;
    prefix) mkdir -p "$PREFIX$1" ;;
    apply) install -d -m "$2" -o "${3%%:*}" -g "${3##*:}" "$1" ;;
  esac
}

[ "$MODE" != apply ] || [ "$(id -u)" = 0 ] || { echo "--apply needs root (sudo)" >&2; exit 2; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

AGENTS_LIST="${AGENTS[*]}"
echo "== keeper install ($MODE) on $OS for agent user(s): $AGENTS_LIST (uid(s): ${AGENT_UIDS[*]})"

echo "-- 1. user $KUSER and group $GROUP (members: $AGENTS_LIST, $KUSER)"
if [ "$OS" = Darwin ]; then
  dscl . -read "/Groups/$GROUP" >/dev/null 2>&1 || run dseditgroup -o create "$GROUP"
  dscl . -read "/Groups/$KUSER" >/dev/null 2>&1 || run dseditgroup -o create "$KUSER"     # private group, no members
  KGID=$(dscl . -read "/Groups/$KUSER" PrimaryGroupID 2>/dev/null | awk '{print $2}' || true)
  KGID=${KGID:-"<gid of $KUSER>"}          # dry run: the group does not exist yet
  if ! dscl . -read "/Users/$KUSER" >/dev/null 2>&1; then
    KUID=$(for i in $(seq 450 499); do dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$i" || { echo "$i"; break; }; done)
    run dscl . -create "/Users/$KUSER"
    run dscl . -create "/Users/$KUSER" UniqueID "$KUID"
    run dscl . -create "/Users/$KUSER" PrimaryGroupID "$KGID"     # its own group; not staff, where the agent is
    run dscl . -create "/Users/$KUSER" UserShell /usr/bin/false
    run dscl . -create "/Users/$KUSER" NFSHomeDirectory /var/empty
    run dscl . -create "/Users/$KUSER" IsHidden 1
  fi
  for AGENT in "${AGENTS[@]}"; do
    run dseditgroup -o edit -a "$AGENT" -t user "$GROUP"
  done
  run dseditgroup -o edit -a "$KUSER" -t user "$GROUP"
else
  getent group "$GROUP" >/dev/null || run groupadd --system "$GROUP"
  id "$KUSER" >/dev/null 2>&1 || run useradd --system --user-group --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin "$KUSER"
  run usermod -a -G "$GROUP" "$KUSER"
  for AGENT in "${AGENTS[@]}"; do
    run usermod -a -G "$GROUP" "$AGENT"               # additive only (-a): never drops a membership a past run granted
  done
fi

echo "-- 2. root-owned code in $LIB (the agent cannot edit it)"
# Council review (08/10): root-owned files are only safe if no parent directory lets the agent rename or replace them.
# /var/lib/keeper itself belongs to _keeper by design (700), so only its parents are checked: checking the directory
# made every reinstall refuse ("not root-owned") once a first install had created it.
CHAIN_BAD=$("$PY" - "$BASE" /etc/keeper /var/lib "$(dirname "$MANAGED")" "$(dirname "$SERVICE")" <<'PYEOF'
import os, stat, sys
bad = []
for target in sys.argv[1:]:
    p = os.path.realpath(target)
    while True:
        if os.path.lexists(p):
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
                bad.append(p)
        if p == "/":
            break
        p = os.path.dirname(p)
print(" ".join(sorted(set(bad))))
PYEOF
)
if [ -n "$CHAIN_BAD" ]; then
  echo "   UNSAFE: not root-owned, or writable by others: $CHAIN_BAD" >&2
  [ "$MODE" != apply ] || { echo "refusing to install: fix these directories first" >&2; exit 3; }
else
  echo "   parent directories: root-owned, not writable by others"
fi
mkd "$BASE" 755 "root:$ROOTGRP"
mkd "$LIB" 755 "root:$ROOTGRP"
mkd "$BIN" 755 "root:$ROOTGRP"
for f in "$HERE/keeperd.py" "$HERE/journal.py" "$HERE/tier0.py" "$HERE/tiers.py" "$HERE/reviewer.py" "$HERE/scriptscan.py" "$HERE/keeper_run.py" "$REPO/council/ops_council.py" "$HERE/keeper_client.py" "$REPO/go-gate/go_gate.py" "$REPO/secret-guard/secret_guard.py"; do
  put "$LIB/$(basename "$f")" 644 "root:$ROOTGRP" "$f"
done
printf '#!/bin/sh\nexec /usr/bin/env -i %s -I %s/keeper_client.py propose "$@"\n' "$PY" "$LIB" > "$TMP/keeper-propose"
printf '#!/bin/sh\nexec /usr/bin/env -i %s -I %s/keeper_client.py status\n' "$PY" "$LIB" > "$TMP/keeper-status"
printf '#!/bin/sh\nexec /usr/bin/env -i %s -I %s/keeper_client.py done "$@"\n' "$PY" "$LIB" > "$TMP/keeper-done"
printf '%s\n' "$GATE_MODE" > "$TMP/mode"      # observe: the hook lets changes through if keeperd is down
put "$LIB/mode" 644 "root:$ROOTGRP" "$TMP/mode"
put "$BIN/keeper-propose" 755 "root:$ROOTGRP" "$TMP/keeper-propose"
put "$BIN/keeper-status" 755 "root:$ROOTGRP" "$TMP/keeper-status"
put "$BIN/keeper-done" 755 "root:$ROOTGRP" "$TMP/keeper-done"
# keeper-run: runs a script from the bytes the daemon reviewed. It keeps the caller's environment (the script needs it), so the stub only
# drops the variables that change what a program is; the wrapper itself refuses to run if one is still set. Absolute path only: the hook
# accepts nothing else.
printf '#!/bin/sh\nexec /usr/bin/env -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u DYLD_INSERT_LIBRARIES -u DYLD_LIBRARY_PATH -u DYLD_FRAMEWORK_PATH -u BASH_ENV -u ENV %s -I %s/keeper_run.py "$@"\n' "$PY" "$LIB" > "$TMP/keeper-run"
put "$BIN/keeper-run" 755 "root:$ROOTGRP" "$TMP/keeper-run"
# For the human, as root: the log summary, printed locally. Mode 700, never setuid: the agent must not be able to run it
# (the script also refuses anyone who is not root, and the log itself belongs to $KUSER).
printf '#!/bin/sh\nexec /usr/bin/env -i %s -I %s/keeperd.py --summary "$@"\n' "$PY" "$LIB" > "$TMP/keeper-summary"
put "$BIN/keeper-summary" 700 "root:$ROOTGRP" "$TMP/keeper-summary"
# Same for the journal check: root only, prints a count or a line number, never a record.
printf '#!/bin/sh\nexec /usr/bin/env -i %s -I %s/keeperd.py --journal "$@"\n' "$PY" "$LIB" > "$TMP/keeper-journal"
put "$BIN/keeper-journal" 700 "root:$ROOTGRP" "$TMP/keeper-journal"

echo "-- 3. config, state and socket directory"
# A reinstall MERGES into an existing config.json (owner review, 20/10): only the keys this installer run is
# actually in charge of (the ones below, driven by its command-line options) are set; every other key already in
# the file -- known to this script or not, a future version's key included -- is kept exactly as it is. This is
# the only way a value the owner edited by hand after install (say max_proposals_per_hour, which the installer
# never writes at all) survives the next --apply instead of silently reverting to a script default.
#
# agent_uids is the one key above that is itself a set the owner may have grown by hand (a second, unattended
# actor added per docs/deploy-keeper-server.md's old §2.2) or through an earlier --agent-user list: a reinstall
# UNIONS this run's resolved uids into whatever is already there instead of replacing it (owner review, 21/10 --
# the bug this fixes: every --apply used to drop back to a single uid, silently removing the second user from a
# two-user topology). --replace-agent-uids opts out of the union and sets agent_uids to exactly this run's list.
EXISTING_CONFIG=/etc/keeper/config.json; [ "$MODE" = prefix ] && EXISTING_CONFIG="$PREFIX/etc/keeper/config.json"
"$PY" - "$OWNER" "$CHAT" "$AGENT_HOME" "$GROUP" "$RUN_DIR" "$GATE_MODE" "$UI_LANG" "$HOOK_TIMEOUT" "$WAIT_MAX" "$EXISTING_CONFIG" \
  "$REPLACE_AGENT_UIDS" "${#AGENT_UIDS[@]}" "${AGENT_UIDS[@]}" ${SAFE_REPOS[@]+"${SAFE_REPOS[@]}"} > "$TMP/config.json" <<'PYEOF'
import json, os, sys
o, c, home, grp, run, mode, lang, hook_timeout, wait_max, existing, replace_flag, n_uids = sys.argv[1:13]
rest = sys.argv[13:]
n_uids = int(n_uids)
uids, safe_repos = [int(x) for x in rest[:n_uids]], rest[n_uids:]
cur = {}
if os.path.exists(existing):
    cur = json.load(open(existing))          # unreadable JSON: stop here, the install fails before writing
existing_uids = cur.get("agent_uids") or []
note = []
if replace_flag == "1":
    final_uids = uids
    dropped = [u for u in existing_uids if u not in final_uids]
    note.append("agent_uids: replaced with %s (--replace-agent-uids)" % final_uids)
    if dropped:
        note.append("agent_uids: dropped (not in this run's --agent-user list) %s" % dropped)
else:
    added = [u for u in uids if u not in existing_uids]
    kept_requested = [u for u in uids if u in existing_uids]
    kept_other = [u for u in existing_uids if u not in uids]
    final_uids = existing_uids + added
    if added:
        note.append("agent_uids: added %s" % added)
    if kept_requested:
        note.append("agent_uids: kept (already present) %s" % kept_requested)
    if kept_other:
        note.append("agent_uids: also kept, untouched by this run %s" % kept_other)
    if not note:
        note.append("agent_uids: %s" % final_uids)
for line in note:
    print("   " + line, file=sys.stderr)
cur.update({"owner_id": int(o), "chat_id": int(c), "agent_uids": final_uids, "agent_home": home,
            "client_group": grp, "socket": run + "/keeper.sock", "state_dir": "/var/lib/keeper",
            "bot_token_file": "/etc/keeper/bot.token", "mode": mode, "lang": lang,
            "hook_timeout_sec": int(hook_timeout), "wait_max_sec": int(wait_max),
            "safe_git_repos": safe_repos})
print(json.dumps(cur, indent=1))
PYEOF
if [ -e "$EXISTING_CONFIG" ]; then
  echo "   /etc/keeper/config.json exists: merged (this run's options refreshed, every other existing key kept as-is)"
fi
mkd /etc/keeper 750 "root:$KUSER"
put /etc/keeper/config.json 640 "root:$KUSER" "$TMP/config.json"
mkd /var/lib/keeper 700 "$KUSER:$GROUP"
[ "$OS" = Darwin ] && mkd "$RUN_DIR" 750 "$KUSER:$GROUP"
if [ "$MODE" = apply ] && [ ! -s /etc/keeper/bot.token ]; then
  echo "   Paste the keeper bot's token (from BotFather; input hidden), then Enter:"
  IFS= read -rs TOKEN < /dev/tty
  ( umask 077; printf '%s' "$TOKEN" > /etc/keeper/bot.token )
  unset TOKEN
  chown "$KUSER" /etc/keeper/bot.token; chmod 400 /etc/keeper/bot.token
  echo "   token stored in /etc/keeper/bot.token (readable by $KUSER only)"
else
  echo "   bot token: /etc/keeper/bot.token (400, $KUSER); asked on the terminal with --apply"
fi

echo "-- 4. service"
if [ "$OS" = Darwin ]; then
  cat > "$TMP/svc" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>io.github.renocz.keeper</string>
  <key>UserName</key><string>$KUSER</string>
  <key>GroupName</key><string>$KUSER</string>
  <key>InitGroups</key><true/>
  <key>ProgramArguments</key><array><string>$PY</string><string>-I</string><string>$LIB/keeperd.py</string><string>/etc/keeper/config.json</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/lib/keeper/stderr.log</string>
</dict></plist>
EOF
  put "$SERVICE" 644 "root:wheel" "$TMP/svc"
  if [ "$MODE" = apply ]; then                                       # re-install: unload the old service first
    launchctl bootout system/io.github.renocz.keeper 2>/dev/null || true
    # bootout returns before launchd has finished; bootstrapping too early fails with "5: Input/output error"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      launchctl print system/io.github.renocz.keeper >/dev/null 2>&1 || break
      sleep 1
    done
  fi
  run launchctl bootstrap system "$SERVICE"
else
  cat > "$TMP/svc" <<EOF
[Unit]
Description=keeper: human approvals for the coding agent (agent-ops-guardrails)
After=network-online.target
Wants=network-online.target

[Service]
User=$KUSER
Group=$GROUP
# Group= replaces the PRIMARY group of $KUSER in the process, and /etc/keeper/config.json is root:$KUSER 640: without this line
# keeperd cannot read its own config (PermissionError, restart loop) -- found by the first real --apply on Debian 12, 25/10/2026.
SupplementaryGroups=$KUSER
ExecStart=$PY -I $LIB/keeperd.py /etc/keeper/config.json
Restart=always
RestartSec=5
RuntimeDirectory=keeper
RuntimeDirectoryMode=0750
StateDirectory=keeper
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
ReadWritePaths=/var/lib/keeper

[Install]
WantedBy=multi-user.target
EOF
  put "$SERVICE" 644 "root:root" "$TMP/svc"
  run systemctl daemon-reload
  run systemctl enable --now keeper.service
fi

echo "-- 5. Claude Code managed settings: $MANAGED"
# Council review (08/10): existing managed settings are merged (backup kept), never skipped: a keeper without its
# hook registered would gate nothing.
EXISTING="$MANAGED"; [ "$MODE" = prefix ] && EXISTING="$PREFIX$MANAGED"
"$PY" - "$HOOK_CMD" "$BASE" "$EXISTING" "$HOOK_TIMEOUT" "$MANAGED_HOOKS_ONLY" > "$TMP/managed.json" <<'PYEOF'
import json, os, sys
cmd, base, existing, hook_timeout, managed_only = sys.argv[1:]
cur = {}
if os.path.exists(existing):
    cur = json.load(open(existing))          # unreadable JSON: stop here, the install fails before writing
paths = (base + "/**", "/etc/keeper/**", "/var/lib/keeper/**")
# Measured on Claude Code 2.1.302 (20/10/2026): only Edit(path) deny rules match (they cover every file-editing tool);
# a Write(path) rule matches nothing and Claude Code prints a warning at every start. Earlier installs wrote both.
deny = [f"Edit({p})" for p in paths]
legacy = [f"Write({p})" for p in paths]
pre = cur.setdefault("hooks", {}).setdefault("PreToolUse", [])
mine = [h for e in pre for h in e.get("hooks", []) if h.get("command") == cmd]
# Measured on Claude Code 2.1.302 (20/10/2026): a PreToolUse hook that exceeds its "timeout" does NOT block the tool call
# (the command ran after ~67 s); with "onFailure": "block" it is blocked. So the keeper hook always carries both.
for h in mine:
    h["timeout"] = int(hook_timeout)           # a reinstall upgrades an old entry that had none (never a duplicate)
    h["onFailure"] = "block"
if not mine:
    pre.insert(0, {"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": int(hook_timeout),
                                               "onFailure": "block"}]})
# 18/11/2026: the keeper learns which host each Chrome tab is really on from the extension's own tool results, through
# a PostToolUse hook limited to the Chrome tools (keeper_client.py ignores any other event and any other tool).
post = cur["hooks"].setdefault("PostToolUse", [])
if not any(h.get("command") == cmd for e in post for h in e.get("hooks", [])):
    post.append({"matcher": "mcp__claude-in-chrome__.*", "hooks": [{"type": "command", "command": cmd, "timeout": 10}]})
# Issue 18: the end of a session ends the plans that live "until done" (keeper_client.py answers only this one event).
end = cur["hooks"].setdefault("SessionEnd", [])
if not any(h.get("command") == cmd for e in end for h in e.get("hooks", [])):
    end.append({"hooks": [{"type": "command", "command": cmd, "timeout": 10}]})
# 23/11/2026 (measured on a real Claude Code): hooks of the project, `--settings` and the user all run next to the managed ones, in
# parallel, and a hook that returns `updatedInput` can rewrite a call the keeper just allowed; the rewritten command is not shown to
# any hook again. `allowManagedHooksOnly` (documented) blocks user, project, local and plugin hooks. It is opt-in because it also
# stops the user's own hooks (secret-guard, go-gate registered in ~/.claude/settings.json) unless they are registered in the
# managed settings too. A reinstall without the flag never removes it.
if managed_only == "1":
    cur["allowManagedHooksOnly"] = True
d = cur.setdefault("permissions", {}).setdefault("deny", [])
d[:] = [x for x in d if x not in legacy]       # drop the useless Write(...) duplicates an earlier install wrote
d += [x for x in deny if x not in d]
print(json.dumps(cur, indent=1))
PYEOF
if [ -e "$EXISTING" ]; then
  echo "   $MANAGED exists: merged (keeper hook first, deny rules added); backup kept as .bak-keeper"
  diff <("$PY" -m json.tool --indent 1 "$EXISTING") "$TMP/managed.json" | sed 's/^/     /' || true
  [ "$MODE" != apply ] || cp -p "$MANAGED" "$MANAGED.bak-keeper"
  [ "$MODE" != prefix ] || cp -p "$EXISTING" "$EXISTING.bak-keeper"
fi
put "$MANAGED" 644 "root:$ROOTGRP" "$TMP/managed.json"

echo "-- 6. after install"
cat <<EOF
   - Restart every Claude Code session that was already open before this (re)install: a running session keeps the
     hooks it started with, so it will not pick up the keeper hook until restarted.
   - Remove go-gate's own PreToolUse/Stop/UserPromptSubmit hook from ~/.claude/settings.json (keeper replaces it).
   - The hook and the deny rules just written to $MANAGED are global and root-owned: identical for every
     --agent-user, not one entry per user. Only the socket-level allow-list (agent_uids, below) and the
     keeperclients group membership are per-user.
   - Check as each of: $AGENTS_LIST -- each must FAIL: write /var/lib/keeper/state.json; edit $LIB/keeperd.py;
     rename $BASE; kill keeperd; send {"op":"approve"} to the socket; set "disableAllHooks": true in
     ~/.claude/settings.json and see whether the managed hook still runs (it must).
   - agent_uids now holds: ${AGENT_UIDS[*]} (one per --agent-user above, merged with whatever was already in
     /etc/keeper/config.json unless --replace-agent-uids was given -- see section 3's own output above).
   - The agent proposes with: $BIN/keeper-propose --scope "id=… ; targets=… ; actions=… ; ttl=60" --text "why"
   - On the keeper bot: /stop revokes every active and pending plan right now; /status shows the mode and what is
     active or pending; /plans [n] shows the last plan events; /summary [days] (alias /resume) shows the refusal/
     approval log; /help lists these on the bot itself. All five also show up in Telegram's "/" menu for this chat.
   - Start in --observe for a day if you want only logs, then block mode for a week before v1.0.
EOF
[ "$MODE" = apply ] || echo "== nothing was installed ($MODE). Re-run with --apply (as root) to install."
