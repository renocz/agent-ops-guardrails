#!/usr/bin/env python3
"""keeperd: holds the human's approvals out of the agent's reach (go-gate step 2). Design: docs/design-keeper.md.

Runs as a dedicated system user (`_keeper`). The agent talks to it over a Unix socket; the human talks to it through a
Telegram bot whose token only this user can read. The agent can propose a plan and ask "is this tool call covered?";
it cannot approve, change or read the approval state.

Requests (one JSON object per line on the socket):
  {"op": "check", "session": s, "tool": "Bash", "input": {...}, "actor": a}   -> {"decision": "allow"|"deny", "reason": …}

`actor` is optional and only ever meaningful when it is a tag set by a root-owned hook command (docs/design-
keeper-server.md §2: a distinct `--settings` profile per systemd unit, not anything the agent's own session can
set) that also appears in the config's `unattended_actors`: it suppresses the Telegram card a `keeper-propose`
would otherwise push, for an agent nobody is watching at the time. It never widens what a call is allowed to do.

The agent proposes a plan by running `keeper-propose --scope "id=… ; targets=… ; actions=… ; ttl=…" --text "why"`.
keeperd sees that command in the hook's check, with the session id Claude Code gave the hook, sends the plan to the
human and refuses the command itself (there is nothing to run). `keeper-status` works the same way. Council review
(08/10): a separate socket op could not know which session proposed.
Sessions are not a security boundary: every session runs as the same agent user. They keep plans apart for clarity.

Standard library only. Python 3.9+.
"""
import collections, contextlib, datetime, hashlib, importlib.util, json, os, re, secrets, shlex, socket, socketserver, struct, sys, \
    threading, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULTS = {"socket": "/var/run/keeper/keeper.sock", "state_dir": "/var/lib/keeper", "agent_uids": [],
            "owner_id": None, "chat_id": None, "bot_token_file": "/etc/keeper/bot.token",
            "ttl_default_min": 60, "ttl_max_min": 240, "pending_max_age_min": 120, "max_proposals_per_hour": 3,
            "mode": "block", "agent_home": None, "client_group": None, "safe_git_repos": [], "lang": "en",
            "wait_max_sec": 50, "hook_timeout_sec": 60, "max_active_plans": 3,
            "standing_plans": [], "unattended_actors": [], "shared_plans": False,
            "free_write_paths": [], "until_done_ceiling_min": 1440, "until_done_idle_min": 0,
            "auto_approval_mode": "observe", "reviewers": {}, "persistent_targets": [], "allowed_programs": []}
UNTIL_DONE_HARD_CAP_MIN = 1440          # a `ttl=done` plan never outlives 24 h, whatever the config file says
MAX_ACTIVE_PLANS_HARD_CAP = 5          # a config typo (or an attempt from a writable config) cannot go past this
# Standing plans (design: docs/design-keeper-server.md §2): a closed, exact-literal allowlist for an agent nobody is
# watching (a systemd timer, e.g.), defined ONLY in the root-owned config file -- never created, approved or widened
# through the socket or Telegram. "Long but bounded": a typo in the config's expires_at cannot create a silent,
# effectively permanent grant, the same defence-in-depth pattern as MAX_ACTIVE_PLANS_HARD_CAP above.
STANDING_MAX_DAYS = 45


def parse_expiry(val, now):
    """A standing plan's `expires_at`: a unix timestamp (int/float), or a "YYYY-MM-DD" string read as UTC midnight.
    Anything else (missing, malformed, wrong type) returns None -- the caller drops the entry rather than guessing
    a default, since a standing plan with no real expiry is exactly the "silently permanent" shape this exists to
    refuse."""
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        try:
            return datetime.datetime.strptime(val, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            return None
    return None


def load_standing(cfg, now):
    """Every usable standing plan from cfg["standing_plans"], keyed by id. A malformed entry (no id, no commands,
    an unparsable or missing expires_at) is dropped and skipped -- never a crash, and never treated as "allow
    everything": the daemon simply has one fewer standing plan than the config intended, which is the fail-closed
    direction, not fail-open. expires_at is clamped to at most STANDING_MAX_DAYS from now regardless of what the
    config says."""
    out = {}
    for raw in cfg.get("standing_plans") or []:
        try:
            sid = str(raw["id"]).strip()
            raw_cmds = raw["commands"]
            if not isinstance(raw_cmds, list):           # a string here would silently iterate into characters
                continue
            cmds = [c.strip() for c in raw_cmds if isinstance(c, str) and c.strip()]
            if not sid or not cmds:
                continue
            exp = parse_expiry(raw.get("expires_at"), now)
            if exp is None:
                continue
            exp = min(exp, now + STANDING_MAX_DAYS * 86400)
            out[sid] = {"commands": cmds, "expires_at": exp, "note": str(raw.get("note") or "")}
        except (KeyError, TypeError, AttributeError):
            continue
    return out
# keeper-propose --wait blocks the PreToolUse hook process. Claude Code kills a command hook at its "timeout" and, on
# PreToolUse, a timed-out hook does NOT block the tool call (it falls through to the normal permission flow), so the
# wait must always end first: wait_max_sec + this margin (one in-flight status poll, process start-up) <= hook_timeout_sec.
HOOK_TIMEOUT_MARGIN_SEC = 10


def effective_wait_max(cfg):
    """The longest --wait the hook may be asked to do: wait_max_sec, clamped under the hook's own timeout."""
    return max(0, min(int(cfg["wait_max_sec"]), int(cfg["hook_timeout_sec"]) - HOOK_TIMEOUT_MARGIN_SEC))


# ---------------------------------------------------------------------------------------------------------------
# What the HUMAN reads on Telegram: one catalogue per language (config key "lang", default "en").
# What the AGENT reads (the deny reasons the hook returns, keeper-status) is not here: it stays English, because it
# is part of the agent contract and of the tests. Callback data (approve:<hash>:<nonce>) is protocol, never translated.
# ---------------------------------------------------------------------------------------------------------------
MESSAGES = {
    "en": {
        "card_head": "🔐 Approval requested",
        "card_plan": "Plan: {id}",
        "card_targets": "Targets: {targets}",
        "card_any": "ANY",
        "card_actions": "Actions: {actions}",
        "card_duration": "Duration: {ttl} min",
        "card_duration_done": "Duration: until the task is done, at most {ttl} min",
        "btn_approve_fixed": "✅ Approve, fixed {n} min",
        "ans_approved_done": "approved until the task is done (at most {ttl} min)",
        "ans_approved_done_evicted": "approved until the task is done (at most {ttl} min); the oldest active plan, {evicted}, was dropped: the limit was reached",
        "card_fingerprint": "Fingerprint: {fp}",
        "card_adds_to": "Adds to the active plans: {ids}",
        "card_replaces": "Renews (same id): {id}",
        "card_replaces_cap": "⚠️ {limit} plans are already active: approving this drops the oldest, {id}.",
        "warn_script": "⚠️ script: the agent may run ANY program during this plan.",
        "warn_delete": "⚠️ delete: the agent may delete files.",
        "warn_no_targets": "⚠️ no targets: the actions apply to everything.",
        "warn_dir_prefix": "⚠️ {dirs}: covers everything under that directory, not just one path.",
        "card_context": "Requested after a refusal: the active plan does not cover {gap}.",
        "card_stop_note": "Stop ends the plan; it does not stop a process already started.",
        "card_explain": "The agent's explanation:",
        "card_tier": "Tier: {tier} ({why})",
        "card_opinion": "Independent opinion ({kind}): {verdict}: {why}",
        "ans_auto_approved": "Plan {id} approved automatically (tier {tier}, {kind}) for {ttl} min. /stop revokes it.",
        "btn_approve": "✅ Approve",
        "btn_reject": "❌ Reject",
        "btn_stop": "⏹ Stop everything",
        "ans_not_owner": "ignored: not the owner",
        "ans_malformed": "ignored: malformed",
        "ans_replay": "ignored: already used",
        "ans_unknown": "ignored: no such pending plan",
        "ans_stopped": "stopped: no plan is active",
        "ans_nothing_active": "nothing was active; pending plans dropped",
        "ans_rejected": "rejected",
        "ans_expired": "expired: ask the agent to propose again",
        "ans_approved": "approved for {ttl} min",
        "ans_approved_evicted": "approved for {ttl} min (the oldest active plan, {evicted}, was dropped: the limit was reached)",
        "ans_stopped_one": "stopped: plan {id}",
        "ans_nothing_active_one": "nothing was active for plan {id}",
        "start_block": "🔐 keeper started: changes now need your approval here.",
        "start_observe": "🔐 keeper started in observe mode: nothing is blocked, events are only logged. "
                         "Send /summary to see what would have been refused.",
        "sum_title": "📊 Keeper summary: last {days} day(s), mode {mode}",
        "sum_empty": "No event in this window.",
        "sum_unreadable": "The log cannot be read.",
        "sum_counts": "Would-deny: {would} | Denied: {denied} | Allowed under an approved plan: {allowed}",
        "sum_by_tool": "By tool: {items}",
        "sum_by_category": "By category: {items}",
        "sum_more": "+{n} more",
        "sum_shapes_head": "Most frequent shapes (would-deny and denied):",
        "sum_shapes_none": "No shape recorded yet.",
        "sum_shapes_unlogged": "{n} event(s) have no recorded shape (logged before this version, or not a known shape).",
        "sum_plans": "Plans: proposed {proposed}, approved {approved}, rejected {rejected}, expired {expired}",
        "sum_errors": "Telegram errors: {n}",
        "sum_polls_cut": "  Idle polls cut off (retried, nothing lost): {n}",
        "sum_ignored": "Ignored: unknown socket peers {socket}, strangers on Telegram {strangers}, proposal floods {floods}",
        "status_title": "📋 Keeper status (mode: {mode})",
        "status_active_line": "• session {session}: plan {id} — actions: {actions}; targets: {targets}; {left} min left",
        "status_no_active": "No plan is active right now.",
        "status_pending": "Pending proposals: {n} (ids: {ids})",
        "status_no_pending": "No pending proposal.",
        "status_hourly": "Proposals in the last hour: {n}/{limit}",
        "status_standing_line": "• standing {id}: {n} command(s), expires in {days} d",
        "status_no_standing": "No standing plan configured.",
        "plans_title": "📜 Last plan events",
        "plans_empty": "No plan event recorded yet.",
        "plans_line": "{at} — {id}: {outcome}",
        "plans_outcome_proposed": "proposed",
        "plans_outcome_approved": "approved",
        "plans_outcome_rejected": "rejected",
        "plans_outcome_expired": "expired",
        "plans_outcome_revoked": "revoked (stop)",
        "help_title": "Commands:",
        "help_stop": "/stop [id] — revoke every active and pending plan right now, or just the one named plan "
                     "(a standing plan's id works too)",
        "help_status": "/status — mode, active/pending plans, proposals left this hour",
        "help_plans": "/plans [n] — last n plan events (default 5, max 20)",
        "help_summary": "/summary [days] — log summary of would-deny/denied/allowed (alias /resume)",
        "help_help": "/help — this list",
        "help_auto": "/auto — automatic approval: mode and whether /stop halted it; /auto on resumes it after a /stop",
        "cmd_desc_auto": "automatic approval: status, or resume after /stop",
        "ans_auto_status": "automatic approval: mode {mode}, {state}",
        "auto_halted": "HALTED by /stop (send /auto on to resume)",
        "auto_running": "not halted",
        "ans_auto_resumed": "automatic approval resumed",
        "ans_auto_not_halted": "automatic approval was not halted",
        "status_auto_halted": "Automatic approval is halted by /stop. Send /auto on to resume it.",
        "cmd_desc_stop": "revoke every active and pending plan",
        "cmd_desc_status": "mode, active/pending plans, proposals left this hour",
        "cmd_desc_plans": "last plan events (proposed/approved/rejected/expired/revoked)",
        "cmd_desc_summary": "log summary over a number of days",
        "cmd_desc_help": "list the available commands",
    },
    "fr": {
        "card_head": "🔐 Demande d'approbation",
        "card_plan": "Plan : {id}",
        "card_targets": "Cibles : {targets}",
        "card_any": "TOUTES",
        "card_actions": "Actions : {actions}",
        "card_duration": "Durée : {ttl} min",
        "card_duration_done": "Durée : jusqu'à la fin de la tâche, {ttl} min au plus",
        "btn_approve_fixed": "✅ Approuver, durée fixe {n} min",
        "ans_approved_done": "approuvé jusqu'à la fin de la tâche ({ttl} min au plus)",
        "ans_approved_done_evicted": "approuvé jusqu'à la fin de la tâche ({ttl} min au plus) ; le plan actif le plus ancien, {evicted}, a été abandonné : la limite était atteinte",
        "card_fingerprint": "Empreinte : {fp}",
        "card_adds_to": "S'ajoute aux plans actifs : {ids}",
        "card_replaces": "Renouvelle (même identifiant) : {id}",
        "card_replaces_cap": "⚠️ {limit} plans sont déjà actifs : approuver ceci abandonne le plus ancien, {id}.",
        "warn_script": "⚠️ script : l'agent peut lancer N'IMPORTE QUEL programme pendant ce plan.",
        "warn_delete": "⚠️ delete : l'agent peut supprimer des fichiers.",
        "warn_no_targets": "⚠️ aucune cible : les actions s'appliquent à tout.",
        "warn_dir_prefix": "⚠️ {dirs} : couvre tout le contenu de ce répertoire, pas un seul chemin.",
        "card_context": "Demandé après un refus : le plan actif ne couvre pas {gap}.",
        "card_stop_note": "Arrêter met fin au plan ; cela n'interrompt pas un processus déjà lancé.",
        "card_explain": "Explication de l'agent :",
        "card_tier": "Niveau : {tier} ({why})",
        "card_opinion": "Avis indépendant ({kind}) : {verdict} : {why}",
        "ans_auto_approved": "Plan {id} approuvé automatiquement (niveau {tier}, {kind}) pour {ttl} min. /stop le révoque.",
        "btn_approve": "✅ Approuver",
        "btn_reject": "❌ Refuser",
        "btn_stop": "⏹ Tout arrêter",
        "ans_not_owner": "ignoré : vous n'êtes pas le propriétaire",
        "ans_malformed": "ignoré : demande mal formée",
        "ans_replay": "ignoré : déjà utilisé",
        "ans_unknown": "ignoré : aucun plan en attente ne correspond",
        "ans_stopped": "arrêté : plus aucun plan n'est actif",
        "ans_nothing_active": "rien n'était actif ; les plans en attente sont abandonnés",
        "ans_rejected": "refusé",
        "ans_expired": "expiré : demandez à l'agent de proposer à nouveau",
        "ans_approved": "approuvé pour {ttl} min",
        "ans_approved_evicted": "approuvé pour {ttl} min (le plan actif le plus ancien, {evicted}, a été abandonné : la limite était atteinte)",
        "ans_stopped_one": "arrêté : plan {id}",
        "ans_nothing_active_one": "rien n'était actif pour le plan {id}",
        "start_block": "🔐 keeper démarré : les modifications demandent maintenant votre approbation ici.",
        "start_observe": "🔐 keeper démarré en mode observation : rien n'est bloqué, les événements sont seulement "
                         "journalisés. Envoyez /summary (ou /resume) pour voir ce qui aurait été refusé.",
        "sum_title": "📊 Résumé du keeper : {days} dernier(s) jour(s), mode {mode}",
        "sum_empty": "Aucun événement sur cette période.",
        "sum_unreadable": "Le journal est illisible.",
        "sum_counts": "Refus simulés : {would} | Refus : {denied} | Autorisés par un plan approuvé : {allowed}",
        "sum_by_tool": "Par outil : {items}",
        "sum_by_category": "Par catégorie : {items}",
        "sum_more": "+{n} autres",
        "sum_shapes_head": "Formes les plus fréquentes (refus simulés et refus) :",
        "sum_shapes_none": "Aucune forme enregistrée pour l'instant.",
        "sum_shapes_unlogged": "{n} événement(s) sans forme enregistrée (journalisés avant cette version, ou forme inconnue).",
        "sum_plans": "Plans : {proposed} proposé(s), {approved} approuvé(s), {rejected} refusé(s), {expired} expiré(s)",
        "sum_errors": "Erreurs Telegram : {n}",
        "sum_polls_cut": "  Sondages inactifs coupés (relancés, rien de perdu) : {n}",
        "sum_ignored": "Ignorés : clients de socket inconnus {socket}, inconnus sur Telegram {strangers}, rafales de propositions {floods}",
        "status_title": "📋 État du keeper (mode : {mode})",
        "status_active_line": "• session {session} : plan {id} — actions : {actions} ; cibles : {targets} ; {left} min restantes",
        "status_no_active": "Aucun plan actif pour le moment.",
        "status_pending": "Propositions en attente : {n} (identifiants : {ids})",
        "status_no_pending": "Aucune proposition en attente.",
        "status_hourly": "Propositions dans la dernière heure : {n}/{limit}",
        "status_standing_line": "• permanent {id} : {n} commande(s), expire dans {days} j",
        "status_no_standing": "Aucun plan permanent configuré.",
        "plans_title": "📜 Derniers événements de plan",
        "plans_empty": "Aucun événement de plan enregistré pour l'instant.",
        "plans_line": "{at} — {id} : {outcome}",
        "plans_outcome_proposed": "proposé",
        "plans_outcome_approved": "approuvé",
        "plans_outcome_rejected": "refusé",
        "plans_outcome_expired": "expiré",
        "plans_outcome_revoked": "révoqué (stop)",
        "help_title": "Commandes :",
        "help_stop": "/stop [id] — révoque immédiatement tout plan actif et toute proposition en attente, ou "
                     "seulement le plan nommé (l'identifiant d'un plan permanent fonctionne aussi)",
        "help_status": "/status — mode, plans actifs/en attente, propositions restantes cette heure",
        "help_plans": "/plans [n] — les n derniers événements de plan (5 par défaut, 20 au maximum)",
        "help_summary": "/summary [jours] — résumé du journal des refus/autorisations (alias /resume)",
        "help_help": "/help — cette liste",
        "help_auto": "/auto — approbation automatique : mode et état d'arrêt par /stop ; /auto on la reprend après un /stop",
        "cmd_desc_auto": "approbation automatique : état, ou reprise après /stop",
        "ans_auto_status": "approbation automatique : mode {mode}, {state}",
        "auto_halted": "ARRÊTÉE par /stop (envoyez /auto on pour la reprendre)",
        "auto_running": "non arrêtée",
        "ans_auto_resumed": "approbation automatique reprise",
        "ans_auto_not_halted": "l'approbation automatique n'était pas arrêtée",
        "status_auto_halted": "L'approbation automatique est arrêtée par /stop. Envoyez /auto on pour la reprendre.",
        "cmd_desc_stop": "révoquer tout plan actif et en attente",
        "cmd_desc_status": "mode, plans actifs/en attente, propositions restantes cette heure",
        "cmd_desc_plans": "derniers événements de plan (proposé/approuvé/refusé/expiré/révoqué)",
        "cmd_desc_summary": "résumé du journal sur un nombre de jours",
        "cmd_desc_help": "lister les commandes disponibles",
    },
}
IGNORED = frozenset({"ans_not_owner", "ans_malformed", "ans_replay", "ans_unknown"})   # answers that are not a decision


def norm_lang(lang):
    """A configured language, or English when it is unknown (a typo in the config must not stop the daemon)."""
    lang = str(lang or "en").lower()
    return lang if lang in MESSAGES else "en"


def t(lang, key, **kw):
    """A human message in `lang`. A key missing from that language falls back to English, never to a crash."""
    for table in (MESSAGES.get(norm_lang(lang), {}), MESSAGES["en"]):
        if key in table:
            try:
                return table[key].format(**kw)
            except (KeyError, IndexError, ValueError):
                continue
    return key


def startup_message(lang, mode):
    """What the human reads when the daemon starts. Anything but "block" is observe, as in Keeper.check(): there nothing
    is refused, so "changes now need your approval" would be a false promise."""
    return t(lang, "start_block" if mode == "block" else "start_observe")


class Msg(str):
    """A rendered human message that remembers its catalogue key: the Telegram layer tests the key, not the words
    (which change with the language)."""
    def __new__(cls, text, key):
        obj = str.__new__(cls, text)
        obj.key = key
        return obj


def render_plan_card(lang, p):
    """The approval message and its buttons. The first lines come from the structured scope, never from the agent's
    prose, so prose cannot hide a wide scope; the agent's explanation comes last, labelled as such."""
    plan, h = p["plan"], p["hash"][:12]
    warn = ""
    # Multiple active plans (requirement 6): say, BEFORE approval, what approving this one will do to the plans
    # already active in this session -- never silently. "first" (no active plan yet) adds nothing, so a session's
    # first card is unchanged (and test_plan_card_in_english_is_unchanged pins that exact text).
    preview = p.get("preview") or {}
    pk = preview.get("kind")
    if pk == "renew":
        warn += t(lang, "card_replaces", id=preview["id"]) + "\n"
    elif pk == "evict":
        warn += t(lang, "card_replaces_cap", id=preview["id"], limit=preview.get("limit", "")) + "\n"
    elif pk == "add":
        warn += t(lang, "card_adds_to", ids=", ".join(preview.get("ids") or [])) + "\n"
    if "script" in plan["actions"]:
        warn += t(lang, "warn_script") + "\n"
    if "delete" in plan["actions"]:
        warn += t(lang, "warn_delete") + "\n"
    if not plan["targets"]:
        warn += t(lang, "warn_no_targets") + "\n"
    dirs = [tg for tg in plan["targets"] if tg.lower().startswith("dir:")]
    if dirs:                                             # K-dir: a subtree grant must be visible, never silent
        warn += t(lang, "warn_dir_prefix", dirs=", ".join(dirs)) + "\n"
    head = "\n".join([t(lang, "card_head"), t(lang, "card_plan", id=plan.get("id") or "-"),
                      t(lang, "card_targets", targets=", ".join(plan["targets"]) or t(lang, "card_any")),
                      t(lang, "card_actions", actions=", ".join(plan["actions"])),
                      t(lang, "card_duration_done" if plan.get("until_done") else "card_duration", ttl=plan["ttl"]),
                      t(lang, "card_fingerprint", fp=h)]) + "\n"
    head += warn
    if p.get("show_tier"):
        head += t(lang, "card_tier", tier=p.get("tier", "?"), why="; ".join(p.get("tier_reasons") or [])[:200]) + "\n"
    op = p.get("opinion")
    if op:
        head += t(lang, "card_opinion", kind=op.get("kind") or "-", verdict=op.get("verdict") or "-",
                  why=" | ".join(str(r) for r in (op.get("reasons") or []))[:400] or "-") + "\n"
    if p.get("context"):                                 # this proposal follows a refusal (item 2): say what of it
        head += t(lang, "card_context", gap=p["context"]) + "\n"
    head += t(lang, "card_stop_note") + "\n———\n" + t(lang, "card_explain") + "\n"
    kb = {"inline_keyboard": [[{"text": t(lang, "btn_approve"), "callback_data": f"approve:{h}:{p['nonce']}"},
                               {"text": t(lang, "btn_reject"), "callback_data": f"reject:{h}:{p['nonce']}"}],
                              [{"text": t(lang, "btn_stop"), "callback_data": "stop:all"}]]}
    if plan.get("until_done"):                           # issue 18: the owner picks "until done" or a fixed time per plan
        kb["inline_keyboard"].insert(1, [{"text": t(lang, "btn_approve_fixed", n=FIXED_ALTERNATIVE_MIN[0]),
                                          "callback_data": f"approvefixed:{h}:{p['nonce']}"}])
    return (head + p["text"])[:4000], kb


FIXED_ALTERNATIVE_MIN = [60]       # what the card's "fixed time" button grants; set from ttl_default_min at Keeper start


def _load_by_path(name, candidates):
    """Load a sibling module by path (the daemon runs under `python3 -I`, which does not add its own directory to sys.path)."""
    for path in candidates:
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError(name)


def load_council_module():
    return _load_by_path("keeper_council", [os.path.join(HERE, "ops_council.py"),
                                            os.path.join(HERE, "..", "council", "ops_council.py")])


RUN_BIN = "/opt/agent-guardrails/bin/keeper-run"
RUN_INTERPRETERS = ("sh", "bash")
RUN_SCRIPT_MAX, RUN_STDIN_MAX, RUN_ARGS_MAX = 200 * 1024, 300 * 1024, 64


def load_tier0_module():
    """keeper/tier0.py, next to this file, loaded by path like the journal and the classifier (`python3 -I`)."""
    spec = importlib.util.spec_from_file_location("keeper_tier0", os.path.join(HERE, "tier0.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


AUTO_MODES = ("off", "observe", "active")


def load_journal_module():
    """keeper/journal.py, next to this file (the daemon runs under `python3 -I`, which does not add its own directory to
    sys.path, so it is loaded by path like the classifier)."""
    spec = importlib.util.spec_from_file_location("keeper_journal", os.path.join(HERE, "journal.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_gate(agent_home=None):
    """The go-gate classifier, from the root-owned copy next to this file. Its protected and scratch paths are the
    agent's (~ = the agent's home), not keeperd's own."""
    if agent_home:
        os.environ["HOME"] = agent_home
    os.environ.pop("GO_GATE_DIR", None)
    path = os.path.join(HERE, "go_gate.py")
    if not os.path.exists(path):
        path = os.path.join(HERE, "..", "go-gate", "go_gate.py")
    spec = importlib.util.spec_from_file_location("go_gate", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if mod.pipeline_stages is None:
        mod.scan, mod.pipeline_stages = mod._load_splitter()
    return mod


# ---------------------------------------------------------------------------------------------------------------
# The log summary (`/summary` on Telegram). It goes to the human only: the log is private to this user, and the agent
# must never read it, so no socket op returns any of this. Three layers keep secrets out of what leaves the machine:
#   1. the log never holds arguments: a denied call is logged as a "shape" (first word, the subcommand of a known
#      CLI, and the category), see command_shape;
#   2. the summary only prints values it has re-validated (tool names, categories, shapes match a strict format);
#   3. the whole text goes through mask_text before it is sent.
# ---------------------------------------------------------------------------------------------------------------
SUMMARY_DAYS_DEFAULT, SUMMARY_DAYS_MAX = 7, 30
PLANS_DEFAULT, PLANS_MAX = 5, 20
TOP_SHAPES, TOP_GROUPS = 10, 10
TELEGRAM_CHUNK = 3900                 # Telegram refuses 4096+; keep a margin
LOG_TAIL_MAX = 32 * 1024 * 1024       # read at most this much of the end of the log (it is append-only and unrotated)
SHAPE_FORMAT = re.compile(r"(?:[A-Za-z0-9_.+:-]{1,40}(?: [a-z][a-z0-9-]{0,24}){0,2}|<…>) … \[[a-z_]{1,16}\]")
# For these CLIs the first word says little ("docker … [deploy]" may be a routine restart or a rebuild): the subcommand
# is kept too, when it is a plain lowercase word. Options are skipped; those listed take a value, which is skipped as well.
SUBCOMMAND_CLIS = {"docker": {"-H", "--host", "--context", "-c", "--config", "--log-level",
                              "-f", "--file", "-p", "--project-name", "--env-file", "--profile"},  # compose options too
                   "git": {"-C", "-c", "--git-dir", "--work-tree", "--namespace"},
                   "kubectl": {"-n", "--namespace", "--context", "--kubeconfig", "-s", "--server"},
                   "systemctl": {"-H", "--host", "-M", "--machine"}, "launchctl": set(), "brew": set(),
                   "apt": {"-o", "-t"}, "apt-get": {"-o", "-t"}, "npm": set(), "pip": set(), "pip3": set(),
                   "gh": {"-R", "--repo"}, "pct": set(), "qm": set(), "zfs": set(), "zpool": set(),
                   "terraform": {"-chdir"}, "helm": {"-n", "--namespace"}}
GROUP_SUBCOMMANDS = {"docker": {"compose", "container", "image", "network", "volume", "system", "buildx", "builder"},
                     "gh": {"pr", "repo", "release", "issue", "workflow", "run", "secret"}, "kubectl": {"rollout", "config"}}
PLAIN_SUBCOMMAND = re.compile(r"[a-z][a-z0-9-]{0,24}")
IDENT_FORMAT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

# Patterns taken from secret-guard (LITERAL_SECRET, the `mask` filter) and go-gate's redact(), kept here so the daemon
# stays standard-library only and does not depend on a hook's file layout. Over-masking is the right failure mode.
_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), "<m>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]*){0,2}"), "<m>"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<m>"),
    (re.compile(r"\b(?:sk-(?:ant-|proj-)?|ghp_|gho_|ghs_|ghu_|github_pat_|glpat-|xox[abpr]-|hf_|cfut_|tskey-)[A-Za-z0-9_-]{8,}"), "<m>"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"), "<m>"),
    (re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"), "<m>"),                                   # Telegram bot token
    (re.compile(r"://[^/@\s:]+:[^/@\s]+@"), "://<m>@"),                                         # user:password@host
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:(?:bearer|basic|token)\s+)?\S+"), r"\1<m>"),
    (re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 <m>"),
    (re.compile(r"(?i)(--?(?:token|key|password|passwd|secret|api-?key|auth-token)[= ]+)[\"']?[^\s\"']+"), r"\1<m>"),
    # {0,40}, not *: unbounded repeats on both sides of the keyword made this quadratic on a long run of word characters
    (re.compile(r"(?i)\b([A-Za-z0-9_.-]{0,40}(?:key|token|secret|passw(?:or)?d|pwd|passphrase|cookie|credential|auth)"
                r"[A-Za-z0-9_.-]{0,40}\s{0,8}[:=]\s{0,8})[\"']?[^\s,\"'}\]]+"), r"\1<m>"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "<m>"),                                               # long hex: hash, key, id
    # a long opaque value: 24+ characters mixing letters and digits. The candidate is matched in one linear pass and then
    # checked, instead of two lookaheads that rescan the rest of the run from every position (quadratic).
    (re.compile(r"\b[A-Za-z0-9+/_=-]{24,}"),
     lambda m: "<m>" if re.search(r"\d", m.group()) and re.search(r"[A-Za-z]", m.group()) else m.group()),
]


def mask_text(text):
    """Replace anything secret-shaped by <m>. Applied to everything the summary sends; also used on the logged shape."""
    text = str(text)
    for rx, repl in _SECRET_PATTERNS:
        text = rx.sub(repl, text)
    return text


def command_shape(tool, stage, cat):
    """What the log keeps of a denied call: its first word and its category, arguments replaced by … (never stored)."""
    first = tool
    if tool == "Bash" and stage:
        words = [w.lstrip("({!") for w in stage.split() if not re.fullmatch(r"[A-Za-z_]\w*=\S*", w)]   # skip VAR=value
        words = [w for w in words if w]
        first = os.path.basename(words[0]) if words else "Bash"
    if not re.fullmatch(r"[A-Za-z0-9_.+:-]{1,40}", first or "") or mask_text(first) != first:
        first = "<…>"                                          # not a plain word (or secret-shaped): say nothing of it
    elif tool == "Bash" and first in SUBCOMMAND_CLIS:
        first = " ".join([first] + subcommands(first, words[1:]))
    cat = str(cat) if re.fullmatch(r"[a-z_]{1,16}", str(cat)) else "other"
    return f"{first} … [{cat}]"[:80]


def subcommands(cli, args):
    """The subcommand of a known CLI (two levels for groups like `docker compose up`), plain lowercase words only and
    masked like the rest; anything else ends the shape, so a value or a path is never kept."""
    out, takes_value, skip = [], SUBCOMMAND_CLIS[cli], False
    for w in args:
        if skip:
            skip = False
            continue
        if w.startswith("-"):
            skip = "=" not in w and w in takes_value
            continue
        if not PLAIN_SUBCOMMAND.fullmatch(w) or mask_text(w) != w:
            break
        out.append(w)
        if len(out) == 2 or out[0] not in GROUP_SUBCOMMANDS.get(cli, ()):
            break
    return out


def split_message(text, limit=TELEGRAM_CHUNK):
    """Cut a long text into messages of at most `limit` characters, on line breaks when possible."""
    chunks, cur = [], ""
    for line in text.split("\n"):
        while len(line) > limit:                               # a single line longer than a message: hard cut
            if cur:
                chunks.append(cur)
                cur = ""
            chunks.append(line[:limit])
            line = line[limit:]
        if cur and len(cur) + 1 + len(line) > limit:
            chunks.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    if cur:
        chunks.append(cur)
    return chunks or [""]


def event_time(rec):
    """Epoch seconds of a log record (its `at` field), or None."""
    try:
        return datetime.datetime.strptime(rec["at"], "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (KeyError, TypeError, ValueError):
        return None


def tally(path, since):
    """Count the events of the log at or after `since` (epoch). Streams the file, reads at most LOG_TAIL_MAX of its end
    and skips lines it cannot parse. A missing log gives empty counts; other OSErrors propagate."""
    st = {"events": 0, "would": 0, "denied": 0, "allowed": 0, "no_shape": 0, "proposed": 0, "approved": 0,
          "rejected": 0, "expired": 0, "tg_errors": 0, "tg_polls_cut": 0, "socket": 0, "strangers": 0, "floods": 0,
          "slow": 0, "worst_lag_s": 0.0,                        # 13/10 timing work: kept simple on purpose
          "tools": collections.Counter(), "cats": collections.Counter(), "shapes": collections.Counter(),
          "tg_types": collections.Counter()}
    single = {"proposed": "proposed", "approved": "approved", "rejected": "rejected",
              "approval-of-expired-plan-ignored": "expired", "telegram-error": "tg_errors",
              "telegram-error-at-start": "tg_errors", "socket-peer-refused": "socket", "proposal-refused-flood": "floods",
              "decision-from-stranger-ignored": "strangers", "command-from-stranger-ignored": "strangers"}
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        return st                                              # a fresh install has no log yet: an empty summary
    with f:
        size = f.seek(0, os.SEEK_END)
        start = max(0, size - LOG_TAIL_MAX)
        f.seek(start)
        if start:
            f.readline()                                       # drop the partial line we landed in
        for raw in f:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            ts = event_time(rec) if isinstance(rec, dict) else None
            if ts is None or ts < since:
                continue
            ev = rec.get("event")
            if ev == "telegram-poll-timeout":                  # an idle long poll cut off: not an error, not an event
                st["tg_polls_cut"] += 1
                continue
            if ev == "telegram-update":                        # 13/10: where a delay sits, not a would-deny/denied event
                lag = rec.get("lag_s")
                handled = rec.get("handled_s")
                if isinstance(lag, (int, float)):
                    st["worst_lag_s"] = max(st["worst_lag_s"], lag)
                if (isinstance(lag, (int, float)) and lag > UPDATE_SLOW_LOG_THRESHOLD) or \
                        (isinstance(handled, (int, float)) and handled > UPDATE_SLOW_LOG_THRESHOLD):
                    st["slow"] += 1
                continue
            if ev in ("telegram-api-slow", "keeper-lock-wait"):  # already only logged past their own threshold
                st["slow"] += 1
                continue
            if ev in ("would-deny", "denied", "allowed") or ev in single:
                st["events"] += 1                              # unknown events (e.g. summary-sent) are not counted
            if ev in ("would-deny", "denied"):
                st["would" if ev == "would-deny" else "denied"] += 1
                tool, cat, shape = rec.get("tool"), rec.get("category"), rec.get("shape")
                st["tools"][tool if isinstance(tool, str) and IDENT_FORMAT.fullmatch(tool) else "<other>"] += 1
                st["cats"][cat if isinstance(cat, str) and IDENT_FORMAT.fullmatch(cat) else "<other>"] += 1
                if isinstance(shape, str) and SHAPE_FORMAT.fullmatch(shape):
                    st["shapes"][shape] += 1
                else:
                    st["no_shape"] += 1
            elif ev == "allowed":
                st["allowed"] += 1
            elif ev in single:
                st[single[ev]] += 1
                if ev.startswith("telegram-error"):            # the exception class name: a network outage, a bad token…
                    err = rec.get("error") if ev == "telegram-error" else "at-start"
                    st["tg_types"][err if isinstance(err, str) and IDENT_FORMAT.fullmatch(err) else "<other>"] += 1
    return st


# Events that make up a plan's lifecycle, each carrying a "plan" id field (set in propose()/decide()); mapped to the
# outcome word /plans shows. Reuses the exact same event names tally() already counts, so the two stay in sync.
PLAN_EVENTS = {"proposed": "proposed", "approved": "approved", "rejected": "rejected",
               "approval-of-expired-plan-ignored": "expired", "revoked-all": "revoked",
               "revoked-one": "revoked", "plan-evicted": "revoked"}


def plan_events(path, limit):
    """The last `limit` plan lifecycle records from the log, each as (at, id, outcome). Same bounded tail read as
    tally(); a missing log gives no events, other OSErrors propagate. `revoked-all` has no id (it is global)."""
    out = []
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        return out
    with f:
        size = f.seek(0, os.SEEK_END)
        start = max(0, size - LOG_TAIL_MAX)
        f.seek(start)
        if start:
            f.readline()
        for raw in f:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(rec, dict) or rec.get("event") not in PLAN_EVENTS:
                continue
            pid = rec.get("plan")
            pid = pid if isinstance(pid, str) and IDENT_FORMAT.fullmatch(pid) else "-"
            out.append((rec.get("at"), pid, PLAN_EVENTS[rec["event"]]))
    return out[-limit:]


def render_summary(lang, st, days, mode):
    """The text of the summary, from the counts of tally(). Layout and wording come from the catalogue."""
    lines = [t(lang, "sum_title", days=days, mode=mode)]
    if not st["events"]:
        return "\n".join(lines + [t(lang, "sum_empty")])
    lines.append(t(lang, "sum_counts", would=st["would"], denied=st["denied"], allowed=st["allowed"]))

    def group(counter, key):
        top = counter.most_common(TOP_GROUPS)
        items = ", ".join(f"{name} {n}" for name, n in top)
        if len(counter) > len(top):
            items += ", " + t(lang, "sum_more", n=len(counter) - len(top))
        lines.append(t(lang, key, items=items))
    if st["tools"]:
        group(st["tools"], "sum_by_tool")
        group(st["cats"], "sum_by_category")
    lines.append(t(lang, "sum_shapes_head"))
    if st["shapes"]:
        lines += [f"{i}. {n}× {shape}" for i, (shape, n) in enumerate(st["shapes"].most_common(TOP_SHAPES), 1)]
    else:
        lines.append(t(lang, "sum_shapes_none"))
    if st["no_shape"]:
        lines.append(t(lang, "sum_shapes_unlogged", n=st["no_shape"]))
    lines.append(t(lang, "sum_plans", proposed=st["proposed"], approved=st["approved"], rejected=st["rejected"],
                   expired=st["expired"]))
    lines.append(t(lang, "sum_errors", n=st["tg_errors"]))
    if st["tg_polls_cut"]:                                     # kept apart: a cut poll loses no update (offset moves on success)
        lines.append(t(lang, "sum_polls_cut", n=st["tg_polls_cut"]))
    if st["tg_types"]:                                         # which kind: URLError (offline, asleep) is not HTTPError (token)
        lines.append("  " + ", ".join(f"{k} {n}" for k, n in st["tg_types"].most_common(5)))
    lines.append(t(lang, "sum_ignored", socket=st["socket"], strangers=st["strangers"], floods=st["floods"]))
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------------------------
# Timing instrumentation (13/10, after the owner reported 1-2 minute lag on clicks and commands): logged with the
# existing log(), no free text, kept small by only firing on the slow path. Measures where a delay could sit:
# waiting for keeper.lock, a single Telegram api() call, and the end-to-end handling of one update.
# ---------------------------------------------------------------------------------------------------------------
LAST_GAP_TTL_S = 600                   # a refusal's "what the plan lacks" is shown on the next card only within 10 min
LOCK_WAIT_LOG_THRESHOLD = 1.0          # log keeper-lock-wait only once the wait itself is user-visible
API_SLOW_LOG_THRESHOLD = 2.0           # log telegram-api-slow only when an api() call is this slow (or failed)
UPDATE_SLOW_LOG_THRESHOLD = 5.0        # tally()'s own "slow" counter: telegram-update is logged for every update
                                        # (never conditional), so this is where "slow enough to count" is decided


def migrate_state(state):
    """Compatibility (requirement 8): before multi-plan support, a session held at most one active plan, as a
    dict directly under `active`. Now `active` is a list. An old state.json is upgraded in place to the list
    form, same plan, same hash, same expiry -- no right is widened, nothing is dropped. A state already in the
    new (list) form, or with no `active` key at all, is returned unchanged. Safe to call on every load, so a
    daemon restarted against a pre-upgrade state.json just works."""
    for s in (state.get("sessions") or {}).values():
        act = s.get("active")
        if isinstance(act, dict):
            s["active"] = [act]
    return state


# ---------------------------------------------------------------------------------------------------------------
# State: approvals live here and only here.
# ---------------------------------------------------------------------------------------------------------------
class Keeper:
    def __init__(self, cfg, notifier, clock=time.time):
        self.cfg, self.notify, self.now = cfg, notifier, clock
        self.lang = norm_lang(cfg.get("lang"))                             # what the human reads; the agent's stays English
        # Requirement 1: several active plans at once, bounded. A config typo or a tampered config file cannot
        # raise this past MAX_ACTIVE_PLANS_HARD_CAP -- the clamp runs here, every time, not just at install.
        self.max_active_plans = max(1, min(int(cfg.get("max_active_plans") or 3), MAX_ACTIVE_PLANS_HARD_CAP))
        # Standing plans (docs/design-keeper-server.md §2): loaded ONLY from cfg, once, at start-up. There is no
        # socket op, Telegram command or agent-reachable code path that writes self.standing -- the only way to
        # create, widen or renew one is a root edit to the config file followed by a daemon restart.
        self.standing = load_standing(cfg, self.now())
        self.unattended_actors = frozenset(str(a) for a in (cfg.get("unattended_actors") or []))
        self.gate = load_gate(cfg.get("agent_home"))
        self.gate.SAFE_GIT_REPOS[:] = cfg.get("safe_git_repos") or []      # K6: trusted repos for git read verbs
        # Free-write notes and documentation: only paths the root-owned config lists; Edit/Write tools only.
        if hasattr(self.gate, "FREE_WRITE_PATHS"):
            self.gate.FREE_WRITE_PATHS[:] = [str(x) for x in (cfg.get("free_write_paths") or [])]
        self.lock = threading.Lock()
        self._lock_holder = None                                           # a short label, set only while held (best effort)
        os.makedirs(cfg["state_dir"], mode=0o700, exist_ok=True)
        self.state_path = os.path.join(cfg["state_dir"], "state.json")
        self.log_path = os.path.join(cfg["state_dir"], "log.jsonl")
        FIXED_ALTERNATIVE_MIN[0] = max(1, min(int(cfg["ttl_default_min"]), int(cfg["ttl_max_min"])))
        try:
            ceiling = int(cfg.get("until_done_ceiling_min") or UNTIL_DONE_HARD_CAP_MIN)
        except (TypeError, ValueError):
            ceiling = UNTIL_DONE_HARD_CAP_MIN
        self.until_done_ceiling = max(1, min(ceiling, UNTIL_DONE_HARD_CAP_MIN))   # clamped here, every time, not just at install
        try:
            self.until_done_idle = max(0, int(cfg.get("until_done_idle_min") or 0))
        except (TypeError, ValueError):
            self.until_done_idle = 0
        self.tier0 = load_tier0_module()
        # Automatic approval: `off`, `observe` (default: record what tier 0 WOULD allow, change nothing) or `active` (root
        # edit of the config after the owner's separate GO). Anything else counts as `off`. Only the root-owned config sets it.
        mode = cfg.get("auto_approval_mode")
        self.auto_mode = mode if mode in AUTO_MODES else "off"
        self.tiers = _load_by_path("keeper_tiers", [os.path.join(HERE, "tiers.py")])
        self._announced = []                       # keeper-run commands the hook allowed, waiting for their wrapper's run-check
        self.scriptscan = _load_by_path("keeper_scriptscan", [os.path.join(HERE, "scriptscan.py")])
        self.journal_mod = load_journal_module()
        self.journal_path = os.path.join(cfg["state_dir"], "journal.jsonl")
        self.journal = self.journal_mod.Journal(self.journal_path, clock=self.now)
        self._journal_failing = False
        self.journal.append("keeper-start", identity={"actor": "keeperd"},
                            result=f"mode={cfg['mode']}; max_active_plans={self.max_active_plans}")
        try:
            self.state = migrate_state(json.load(open(self.state_path)))
        except (OSError, ValueError):
            self.state = {"sessions": {}, "used_nonces": [], "proposals": []}
        self._reclamp_until_done()
        self.state.setdefault("reviewer_usage", {})              # reviewer call times and council runs per month (the caps)
        self.reviewer = _load_by_path("keeper_reviewer", [os.path.join(HERE, "reviewer.py")]).Reviewer(
            cfg, load_council_module(), mask_text, self.state["reviewer_usage"], self.save, clock=self.now)
        self.state.setdefault("auto_halt", False)               # set by /stop (everything); cleared only by the owner's /auto on
        self.state.setdefault("plan_status", {})               # hash12 -> {state, at}; see _record_plan_status
        self.state.setdefault("standing_disabled", [])          # ids stopped at runtime; see _revoke_all
        self.state.setdefault("standing_usage", {})             # id -> {count, last_used}; see _touch_standing

    def _reclamp_until_done(self):
        """A restart (or a lowered ceiling in the config) must not leave a `ttl=done` plan alive past the ceiling the daemon
        enforces now: the stored absolute expiry is cut to approval time + the current ceiling. A clock set backwards is not
        detected (wall-clock time, same limit as every other expiry here)."""
        for s in self.state["sessions"].values():
            for a in s.get("active") or []:
                if a.get("until_done"):
                    a["expires"] = min(a["expires"], a.get("approved_at", 0) + self.until_done_ceiling * 60)

    def save(self):
        tmp = self.state_path + ".tmp"
        old = os.umask(0o077)
        try:
            with open(tmp, "w") as f:
                json.dump(self.state, f)
            os.replace(tmp, self.state_path)
        finally:
            os.umask(old)

    def log(self, rec):
        rec["at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.now()))
        old = os.umask(0o077)
        try:
            with open(self.log_path, "a") as f:
                f.write(json.dumps(rec) + "\n")
        finally:
            os.umask(old)

    def jr(self, event, plans=None, action=None, result=None, identity=None, tier="none", opinion=None):
        """One journal record (keeper/journal.py). Never raises, never changes a decision: a failed write only flips
        `journal.ok`. The identity is the one of the call being checked unless the caller gives its own (a decision
        by the owner on Telegram has no session or socket peer)."""
        ident = identity if identity is not None else dict(getattr(self, "_ident", None) or {})
        ok = self.journal.append(event, identity=ident, action=action, plans=plans, result=result, tier=tier,
                                 opinion=opinion)
        if not ok and not self._journal_failing:                    # say so once per failure streak, in the other log
            self.log({"event": "journal-write-failed"})
        self._journal_failing = not ok
        return ok

    def session(self, sid):
        # shared_plans (13/11/2026, off by default): every session of the agent uses ONE plan bucket, so a relaunched
        # session (new id) still sees the plans the human already approved. Same targets, actions and expiry: no right
        # is widened -- sessions were never a security boundary (same user), they only kept plans apart.
        if self.cfg.get("shared_plans"):
            sid = "shared"
        return self.state["sessions"].setdefault(str(sid or "no-session"), {})

    # ----- agent side ------------------------------------------------------------------------------------------
    def propose(self, sid, text, scope_line, actor=None):
        plan = self.gate.parse_scope("Scope: " + (scope_line or "")) or self.gate.parse_scope(text or "")
        if not plan:
            return {"ok": False, "reason": "no valid scope (actions=edit,git,deploy,api,browser,delete,script,doc)"}
        now = self.now()
        recent = [t for t in self.state["proposals"] if t > now - 3600]
        if len(recent) >= self.cfg["max_proposals_per_hour"]:
            self.log({"event": "proposal-refused-flood", "session": sid})
            return {"ok": False, "reason": f"more than {self.cfg['max_proposals_per_hour']} proposals in an hour"}
        if plan.get("until_done"):
            # Issue 18: lives as long as the task, bounded by the declared max and, whatever it says, by the hard ceiling.
            ttl = min(plan.pop("max_min", None) or self.until_done_ceiling, self.until_done_ceiling)
        else:
            ttl = min(plan.get("ttl") or self.cfg["ttl_default_min"], self.cfg["ttl_max_min"])
            plan.pop("until_done", None)
        plan["ttl"] = ttl
        body = json.dumps({"text": text, "scope": plan}, sort_keys=True)
        phash = hashlib.sha256(body.encode()).hexdigest()
        nonce = secrets.token_hex(8)
        # Requirement 6 (multi-plans): the card must say, BEFORE approval, what approving this plan will do to the plans
        # already active in this session. Purely advisory -- decide() recomputes the real outcome at approval time.
        preview = self._preview_outcome(self.session(sid).get("active") or [], plan)
        tier, tier_why = self.tiers.plan_tier(plan, self.cfg)
        pending = {"plan": plan, "text": (text or "")[:3000], "hash": phash, "nonce": nonce, "proposed_at": now,
                   "preview": preview, "tier": tier, "tier_reasons": tier_why}
        if self.auto_mode == "active":
            pending["show_tier"] = True                  # the card shows the tier and the opinion only once automatic approval is on
        s = self.session(sid)
        last = s.pop("last_gap", None)        # this proposal may follow a refusal; say what of it, once
        # ...but only if the refusal is recent: a refusal from an hour ago has nothing to do with this plan, and
        # showing it on an unrelated card would send the human to read the wrong thing. A bare string (state written
        # by an earlier version, no timestamp) is dropped the same way.
        if isinstance(last, dict) and now - float(last.get("at", 0)) <= LAST_GAP_TTL_S and last.get("text"):
            pending["context"] = last["text"]
        s["pending"] = pending
        self.state["proposals"] = recent + [now]
        self.save()
        self.log({"event": "proposed", "session": sid, "plan": plan.get("id"), "hash": phash[:12]})
        self.jr("proposed", plans=[plan.get("id")], result="pending", tier=str(tier),
                action={"kind": "plan", "hash": phash[:12], "actions": list(plan.get("actions") or []),
                        "targets": [mask_text(t)[:80] for t in (plan.get("targets") or [])][:20], "ttl": ttl,
                        "until_done": bool(plan.get("until_done"))})
        out = {"ok": True, "hash": phash[:12], "message": "sent to the human for approval"}
        # Standing-plan design, §2: an unattended actor's proposal is still recorded (so /plans and /summary show
        # it the next time the owner looks), but must never push a Telegram card -- nobody is there to tap it, and
        # training the owner to approve a card they cannot explain at 3am is worse than no gate. `actor` only ever
        # carries this meaning when it is a root-configured tag (see keeper_client.py): the agent cannot set it.
        if actor is not None and str(actor) in self.unattended_actors:
            self.log({"event": "standing-propose-suppressed", "session": sid, "actor": str(actor),
                       "plan": plan.get("id"), "hash": phash[:12]})
            out["unattended"] = True
        elif self.reviewer.configured() and self.auto_mode in ("observe", "active"):
            if self.auto_mode == "active" and not self.state.get("auto_halt"):
                # The card waits for the opinion: an approved tier 1 or 2 plan never needs one; anything else gets the card
                # with the opinion attached. `run_review` sends it, from a thread, outside the lock.
                out["_review"] = (sid, phash, True)
                out["reviewing"] = True
            else:
                out["_notify"] = (sid, pending)           # observe: the card goes out as today, the opinion is only recorded
                out["_review"] = (sid, phash, False)
        else:
            out["_notify"] = (sid, pending)                   # sent by the caller, outside the lock
        return out

    def _preview_outcome(self, active, new_plan):
        """What approving `new_plan` would do to this session's `active` list, right now (requirement 6). A plan
        with the same id as one already active renews it (requirement 4); otherwise it is added, unless the cap
        is already reached, in which case the oldest active plan would be dropped (requirement 3)."""
        new_id = new_plan.get("id")
        if new_id is not None:
            for a in active:
                if a["plan"].get("id") == new_id:
                    return {"kind": "renew", "id": new_id}
        if len(active) >= self.max_active_plans:
            oldest = min(range(len(active)), key=lambda i: (active[i]["approved_at"], i))
            return {"kind": "evict", "id": active[oldest]["plan"].get("id") or "-", "limit": self.max_active_plans}
        if active:
            return {"kind": "add", "ids": [a["plan"].get("id") or "-" for a in active]}
        return {"kind": "first"}

    # ----- standing plans (docs/design-keeper-server.md §2) -----------------------------------------------------
    def _standing_lookup(self, command):
        """The id of a standing plan whose literal commands include exactly `command` (already stripped), not
        expired, not disabled via /stop -- or None. Exact string equality only, deliberately: no prefix, no
        substring, no pattern. A standing plan is a finite, owner-written list of commands, not a category."""
        now = self.now()
        disabled = self.state.get("standing_disabled") or []
        for sid, p in self.standing.items():
            if sid in disabled or p["expires_at"] <= now:
                continue
            if command in p["commands"]:
                return sid
        return None

    def _touch_standing(self, sid):
        usage = self.state.setdefault("standing_usage", {})
        rec = usage.setdefault(sid, {"count": 0, "last_used": None})
        rec["count"] += 1
        rec["last_used"] = self.now()
        self.save()

    def _standing_view(self):
        """Every currently-valid (not expired, not disabled) standing plan, for keeper-status and /status."""
        now = self.now()
        disabled = self.state.get("standing_disabled") or []
        return [{"id": sid, "commands": p["commands"], "expires_in_days": max(0, int((p["expires_at"] - now) / 86400))}
                for sid, p in sorted(self.standing.items()) if sid not in disabled and p["expires_at"] > now]

    # ----- plan lifecycle (issue 18): usage, end reasons, `keeper-done`, session end, sweep ---------------------------
    def _local(self, ts):
        return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))

    def _new_entry(self, p, auto=False):
        ttl, ud = p["plan"]["ttl"], bool(p["plan"].get("until_done"))
        e = {"plan": p["plan"], "hash": p["hash"], "approved_at": self.now(), "expires": self.now() + ttl * 60,
             "usage": {"calls": 0, "categories": {}, "targets": [], "last": None}}
        if auto:
            e["auto"] = True                              # approved by a reviewer: never covers an irreversible/outbound/secret call
            e["auto_tier"] = p.get("tier")
        if ud:
            e["until_done"] = True
            e["limit_kind"] = "ceiling" if ttl >= self.until_done_ceiling else "declared-max"
        return e

    def _touch_usage(self, a, cat, stage, tool_input):
        """What a plan really covered: number of calls, by category, and which of its own targets were named."""
        u = a.setdefault("usage", {"calls": 0, "categories": {}, "targets": [], "last": None})
        u["calls"] = u.get("calls", 0) + 1
        u.setdefault("categories", {})[cat] = u["categories"].get(cat, 0) + 1
        u["last"] = self.now()
        blob = (stage or "") + " " + str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
        seen = u.setdefault("targets", [])
        for tg in a["plan"].get("targets") or []:
            name = re.sub(r"(?i)^dir:", "", str(tg))
            if name and len(seen) < 20 and mask_text(name)[:80] not in seen \
                    and re.search(r"(?<![\w./-])" + re.escape(name) + r"(?![\w-])", blob):
                seen.append(mask_text(name)[:80])

    def _end_plan(self, sid, a, reason, identity=None):
        """A plan stops covering anything: say why, and what it actually covered (journal + log)."""
        u, plan = a.get("usage") or {}, a["plan"]
        summary = {"kind": "plan-summary", "calls": u.get("calls", 0), "categories": dict(u.get("categories") or {}),
                   "targets_touched": list(u.get("targets") or []), "started": self._local(a.get("approved_at", 0)),
                   "ended": self._local(self.now()), "until_done": bool(plan.get("until_done"))}
        self.log({"event": "plan-ended", "session": sid, "plan": plan.get("id"), "reason": reason})
        self.jr("plan-ended", plans=[plan.get("id")], result=reason,
                identity=identity or {"actor": "keeperd", "session": sid}, action=summary)

    def _expiry_reason(self, a):
        now = self.now()
        if a["expires"] < now:
            return a.get("limit_kind") or "ttl-expired"
        if self.until_done_idle and a.get("until_done"):
            last = (a.get("usage") or {}).get("last") or a.get("approved_at") or now
            if now - last > self.until_done_idle * 60:
                return "idle"
        return None

    def _purge(self, sid, s):
        """The still-valid active plans of session `s`; each plan that just stopped is ended with its reason."""
        keep = []
        for a in s.get("active") or []:
            why = self._expiry_reason(a)
            if why:
                self._end_plan(sid, a, why)
            else:
                keep.append(a)
        if len(keep) != len(s.get("active") or []):
            s["active"] = keep
            self.save()
        return keep

    def sweep(self):
        """Called periodically by the daemon (and by the tests): ends the plans whose time is up even if the agent
        makes no call, so the end is recorded when it happens and not at the next call."""
        for sid, s in list(self.state["sessions"].items()):
            self._purge(sid, s)
        if getattr(self, "_usage_dirty", False):           # at most 30 s of usage counters are lost in a crash
            self._usage_dirty = False
            self.save()

    def done(self, sid, plan_id):
        """`keeper-done [--id X]`: the agent says its task is finished. It can only END plans (never widen): with an id,
        that plan; without, the `ttl=done` plans of this session. Returns the ids ended."""
        s = self.session(sid)
        ended, keep = [], []
        for a in s.get("active") or []:
            hit = (a["plan"].get("id") == plan_id) if plan_id else bool(a.get("until_done"))
            if hit:
                self._end_plan(sid, a, "done")
                ended.append(a["plan"].get("id") or "-")
            else:
                keep.append(a)
        if ended:
            s["active"] = keep
            self.save()
        return ended

    def session_end(self, sid, peer_uid=None):
        """The agent's session ended (Claude Code's SessionEnd hook): its `ttl=done` plans end with it. Fixed-time
        plans keep their own clock. With `shared_plans` the bucket is shared by every session, so one session ending
        proves nothing about the others: nothing is ended."""
        self._ident = {"session": str(sid) if sid is not None else None, "actor": None, "peer_uid": peer_uid}
        if self.cfg.get("shared_plans"):
            return []
        s = self.state["sessions"].get(str(sid or "no-session"))
        if not s:
            return []
        ended, keep = [], []
        for a in s.get("active") or []:
            if a.get("until_done"):
                self._end_plan(str(sid), a, "session-end")
                ended.append(a["plan"].get("id") or "-")
            else:
                keep.append(a)
        if ended:
            s["active"] = keep
            self.save()
        return ended

    # ----- keeper-run (docs/design-tiered-approval.md, section 5) -------------------------------------------------
    @staticmethod
    def _run_key(cwd, interp, script, args):
        try:
            where = os.path.realpath(cwd or "")
        except (OSError, ValueError):
            where = str(cwd)
        return (where, interp, script, tuple(args))

    def run_shape(self, cmd):
        """`/opt/agent-guardrails/bin/keeper-run <sh|bash> <script> [args...] [< file]`, one statement, nothing else: a dict, or None.
        Substitutions (`$( )`, backticks, `<( )`, `${ }`) are refused here: they run code BEFORE keeper-run starts."""
        if not isinstance(cmd, str) or re.search(r"\$\(|`|<\(|>\(|\$\{|\n", cmd):
            return None
        try:
            stmts, _c, balanced = self.gate.scan(cmd)
            if not balanced or len(stmts) != 1 or len(self.gate.pipeline_stages(stmts[0])) != 1:
                return None
            toks = shlex.split(cmd)
        except (ValueError, TypeError):
            return None
        if len(toks) < 3 or toks[0] != RUN_BIN or toks[1] not in RUN_INTERPRETERS or toks[2].startswith("-"):
            return None
        redirect = None
        if len(toks) >= 2 and toks[-2] == "<":
            redirect, toks = toks[-1], toks[:-2]
        elif toks[-1].startswith("<") and len(toks[-1]) > 1 and not toks[-1].startswith(("<<", "<(")):
            redirect, toks = toks[-1][1:], toks[:-1]
        # The shell has already expanded the line when the wrapper starts, so the hook can only match what it can see: no variable, glob,
        # tilde, brace or history expansion, no escape, no control operator.
        if len(toks) < 3 or any(re.search(r"[<>|;&$`*?\[\]{}!\\]", t) or t.startswith("~") for t in toks):
            return None
        return {"interpreter": toks[1], "script": toks[2], "args": toks[3:], "stdin": redirect}

    def _run_deny(self, sid, reason, sha=None, plans=None, opinion=None, extra=None, identity=None):
        act = {"kind": "script", "script_sha256": sha}
        act.update(extra or {})
        self.log({"event": "run-denied", "session": sid})
        self.jr("run-check", plans=plans or [], action=act, result="denied: " + reason[:300], opinion=opinion,
                identity=identity if identity is not None else None, tier="none")
        if self.cfg["mode"] != "block":                                  # observe: recorded, nothing is blocked
            return {"decision": "allow", "reason": "", "sha256": sha, "observed": True}
        return {"decision": "deny", "reason": "keeper: " + reason, "sha256": sha}

    def run_check(self, req, peer_uid=None):
        """The wrapper's question: may THESE bytes run, under this session's plans? Bound to the sha256 of the content, the arguments and
        the plan. A plan the human approved covers the script as any plan does (the scan result is recorded, not enforced). An
        automatically approved plan covers it only if the static scan is clean, every program is on `allowed_programs`, and one reviewer
        answers that the content stays inside the plan; every failure, including a failed journal write, is a denial."""
        import base64, binascii
        sid = None
        self._ident = {"session": None, "actor": None, "peer_uid": peer_uid}
        ident = dict(self._ident)
        try:
            interp, name = req["interpreter"], req["script"]
            args = req.get("args") or []
            script = base64.b64decode(req["script_b64"], validate=True)
            stdin = base64.b64decode(req.get("stdin_b64") or "", validate=True)
            ok = (interp in RUN_INTERPRETERS and isinstance(name, str) and 0 < len(name) <= 512 and isinstance(args, list)
                  and len(args) <= RUN_ARGS_MAX and all(isinstance(a, str) and len(a) <= 4096 and "\x00" not in a for a in args)
                  and len(script) <= RUN_SCRIPT_MAX and len(stdin) <= RUN_STDIN_MAX and "\x00" not in name)
            text = script.decode("utf-8")
            stdin_text = stdin.decode("utf-8") if stdin else None
        except (KeyError, TypeError, ValueError, binascii.Error, UnicodeDecodeError):
            return self._run_deny(sid, "keeper-run: the request is malformed or the script or its input is not UTF-8 text", identity=ident)
        sha = hashlib.sha256(script).hexdigest()
        # The wrapper does not know the agent's session. The hook announced this very command (same directory, interpreter, script and
        # arguments) a moment ago, with the session it came from; no announcement, no verdict: keeper-run only works as a tool call the
        # hook has seen.
        with self.lock_scope("run-announce"):
            key = self._run_key(req.get("cwd"), interp if isinstance(interp, str) else "", name if isinstance(name, str) else "",
                                args if isinstance(args, list) else [])
            now = self.now()
            self._announced = [x for x in self._announced if x["at"] > now - 120]
            hit = next((x for x in self._announced if x["key"] == key), None)
            if hit:
                self._announced.remove(hit)
        if hit is None:
            return self._run_deny(None, "keeper-run was not announced by the hook: run it as a Bash command, by its absolute path, with "
                                  "plain arguments (no variable, glob or substitution)", sha, identity=ident)
        sid = hit["sid"]
        ident["session"] = self._ident["session"] = str(sid) if sid is not None else None
        if not ok:
            return self._run_deny(sid, "keeper-run: the interpreter, the script name or the arguments are out of bounds", sha=sha, identity=ident)
        extra = {"interpreter": interp, "script_len": len(script), "stdin_sha256": hashlib.sha256(stdin).hexdigest() if stdin else None,
                 "stdin_len": len(stdin), "args_count": len(args), "args_hmac": self.journal.fingerprint("\0".join(args))}
        cmdline = interp + " " + " ".join(shlex.quote(x) for x in [name] + args)
        with self.lock_scope("run-check"):
            self.gate.CWD = req.get("cwd")
            active = self._purge(str(sid), self.session(sid))
            cands = [a for a in active if "script" in a["plan"].get("actions", [])]
            if not cands:
                return self._run_deny(sid, "no active plan whose actions include `script`; propose one with keeper-propose", sha, extra=extra, identity=ident)
            cover, gaps = None, []
            for a in sorted(cands, key=lambda a: bool(a.get("auto"))):      # a plan the human approved first
                g_ = self.gate.coverage_gap(a["plan"], "Bash", {"command": cmdline}, "script", cmdline)
                if g_ is None:
                    cover = a
                    break
                gaps.append(f"plan '{a['plan'].get('id') or '-'}': {self.gate.describe_gap(g_, a['plan'])}")
            if cover is None:
                return self._run_deny(sid, "no active plan covers this script: " + "; ".join(gaps)[:400], sha, extra=extra, identity=ident)
            plan, plan_id = cover["plan"], cover["plan"].get("id")
            scan = self.scriptscan.scan(text, self.gate, self.cfg.get("allowed_programs") or [])
            extra.update({"scan_eligible": scan["eligible"], "scan_dynamic": [d[:80] for d in scan["dynamic"]][:6],
                          "programs": scan["programs"][:20], "remote_programs": scan["remote_programs"][:20],
                          "programs_outside_list": scan["outside"][:20]})
            if not cover.get("auto"):
                self._usage_dirty = True
                self._touch_usage(cover, "script", cmdline, {})
                self.jr("run-check", plans=[plan_id], action=dict(extra, kind="script", script_sha256=sha),
                        result="allowed under a plan the human approved", identity=ident, tier="human")
                return {"decision": "allow", "reason": "", "sha256": sha}
            if self.state.get("auto_halt") or self.auto_mode != "active":
                return self._run_deny(sid, "automatic approval is halted or off: a plan the human approves must cover this script",
                                      sha, [plan_id], extra=extra, identity=ident)
            if not scan["eligible"]:
                why = "; ".join(scan["dynamic"][:3] + [f"program(s) not on allowed_programs: {', '.join(scan['outside'][:6])}"
                                                       for _ in [0] if scan["outside"]])
                return self._run_deny(sid, "this script cannot be approved automatically (" + why[:300] + "); the human must approve a plan "
                                           "covering it", sha, [plan_id], extra=extra, identity=ident)
            entry_hash = cover["hash"]
        res = self.reviewer.review_script(plan, text, args, stdin_text)        # network, outside the lock
        op = self._opinion(res)
        with self.lock_scope("run-check-done"):
            still = [a for a in self._purge(str(sid), self.session(sid)) if a["hash"] == entry_hash]
            if not still or self.state.get("auto_halt") or self.auto_mode != "active":
                return self._run_deny(sid, "the plan ended or automatic approval was halted while the script was reviewed", sha, [plan_id],
                                      opinion=op, extra=extra, identity=ident)
            if not self.reviewer.approves_script(res):
                return self._run_deny(sid, "the reviewer did not approve this script (" + "; ".join(res.get("reasons") or [])[:250] + "); the "
                                           "human must approve a plan covering it", sha, [plan_id], opinion=op, extra=extra, identity=ident)
            recorded = self.jr("run-check", plans=[plan_id], action=dict(extra, kind="script", script_sha256=sha), opinion=op,
                               result="allowed: the reviewer found the content inside the approved plan", identity=ident,
                               tier=str(cover.get("auto_tier") or "auto"))
            if not recorded:                                                    # no automatic approval without its durable record
                return self._run_deny(sid, "the journal could not record the approval", sha, [plan_id], opinion=op, extra=extra, identity=ident)
            self._usage_dirty = True
            self._touch_usage(still[0], "script", cmdline, {})
            return {"decision": "allow", "reason": "", "sha256": sha}

    def keeper_command(self, cmd):
        """`keeper-propose …` or `keeper-status` alone in a Bash call: (name, {option: value}), else None."""
        try:
            stmts, _c, balanced = self.gate.scan(cmd)
            if not balanced or len(stmts) != 1 or len(self.gate.pipeline_stages(stmts[0])) != 1:
                return None
            toks = shlex.split(cmd)
        except (ValueError, TypeError):
            return None
        name = os.path.basename(toks[0]) if toks else ""
        if name not in ("keeper-propose", "keeper-status", "keeper-done") \
                or os.path.dirname(toks[0]) not in ("", "/opt/agent-guardrails/bin"):
            return None
        allowed = {"keeper-propose": ("--scope", "--text", "--wait"), "keeper-done": ("--id",)}.get(name, ("--scope", "--text"))
        opts, i = {}, 1
        while i < len(toks):
            if toks[i] in allowed and i + 1 < len(toks):
                opts[toks[i][2:]] = toks[i + 1]
                i += 2
            else:
                return None
        if "id" in opts and not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", opts["id"]):
            return None
        if "wait" in opts and not re.fullmatch(r"\d{1,7}", opts["wait"]):     # a plain non-negative integer only
            return None                                                      # (clamped to wait_max_sec in check());
            # anything else (negative, decimal, non-numeric) is not recognized, same fallback as any other option
        return name, opts

    def observe(self, sid, tool, response):
        """PostToolUse of a Chrome tool: remember which host each tab really is on (in memory only, per session)."""
        if not hasattr(self, "tab_origins"):
            self.tab_origins = {}
        found = self.gate.parse_tab_context(response)
        self.tab_origins.setdefault(str(sid), {}).update(found)
        self.log({"event": "observe", "session": sid, "tool": tool, "tabs": len(found)})

    def check(self, sid, tool, tool_input, cwd=None, actor=None, peer_uid=None):
        self._ident = {"session": str(sid) if sid is not None else None, "actor": actor, "peer_uid": peer_uid}
        self.gate.CWD = cwd                                            # the dir the agent ran the tool in (K6)
        self.gate.TAB_ORIGINS.clear()
        self.gate.TAB_ORIGINS.update(getattr(self, "tab_origins", {}).get(str(sid), {}))
        kc = self.keeper_command(tool_input.get("command", "")) if tool == "Bash" else None
        if kc and kc[0] == "keeper-done":
            ended = self.done(sid, kc[1].get("id"))
            return {"decision": "deny", "reason": ("keeper: plan(s) " + ", ".join(ended) + " ended (done). Nothing was run."
                                                    ) if ended else "keeper: no plan to end. Nothing was run."}
        if kc and kc[0] == "keeper-status":
            return {"decision": "deny", "reason": "keeper status (nothing was run): " + json.dumps(self.status(sid))}
        if kc:
            opts = kc[1]
            out = self.propose(sid, opts.get("text", ""), opts.get("scope", ""), actor=actor)
            if out.get("unattended"):
                why = (f"keeper: plan recorded for the owner's next review (fingerprint {out['hash']}); no alert was "
                       "sent (unattended actor, nobody is watching right now). Nothing was run." if out["ok"]
                       else f"keeper: proposal refused: {out['reason']}")
            else:
                why = (f"keeper: plan sent to the human for approval (fingerprint {out['hash']}). Nothing was run. Wait for "
                       "their decision, then retry the actions." if out["ok"] else f"keeper: proposal refused: {out['reason']}")
                if out.get("reviewing"):
                    why = (f"keeper: plan submitted for automatic review (fingerprint {out['hash']}). Nothing was run. If it is "
                           "not approved automatically it goes to the human. Wait for the decision, then retry the actions.")
            res = {"decision": "deny", "reason": why}
            if out.get("_review"):
                res["_review"] = out["_review"]
            if out.get("_notify"):
                res["_notify"] = out["_notify"]
            if out["ok"] and "wait" in opts and not out.get("unattended"):
                # The hook polls keeperd's "status" op (by fingerprint only) for up to this many seconds instead of
                # the agent having to re-run keeper-status itself. Clamped here, never inside propose(): wait is a
                # per-call client preference, not part of the plan, and must never enter the plan's hash/scope.
                # Skipped for an unattended actor (design §2): nobody is there to decide, so waiting would only
                # burn the headless job's own time budget on every single run.
                res["hash"], res["wait"] = out["hash"], min(int(opts["wait"]), effective_wait_max(self.cfg))
            return res
        rs = self.run_shape(tool_input.get("command", "")) if tool == "Bash" else None
        if rs:
            # `keeper-run <sh|bash> <script> [args] [< input]`, by its absolute path: the hook cannot judge the content, so it only
            # checks that the session holds a plan with the action `script`; the verdict that counts is the daemon's `run-check`,
            # taken on the bytes the wrapper reads once and then executes.
            s_ = self.session(sid)
            active = self._purge(sid, s_)
            if any("script" in a["plan"].get("actions", []) for a in active) or self.cfg["mode"] != "block":
                now = self.now()
                self._announced = [x for x in self._announced if x["at"] > now - 120][-50:] + [
                    {"key": self._run_key(cwd, rs["interpreter"], rs["script"], rs["args"]), "sid": sid, "at": now}]
                return {"decision": "allow", "reason": ""}
            why = "keeper: keeper-run runs a script only under an active plan whose actions include `script`. Propose one with keeper-propose."
            self.log({"event": "denied", "session": sid, "tool": tool, "category": "script", "shape": "keeper-run … [script]", "plans": []})
            return {"decision": "deny", "reason": why}
        if tool == "Bash":
            # Standing plans (design §2): an exact literal match is allowed immediately, logged, and never even
            # reaches the heuristic classifier below -- there is no category/target ambiguity to get wrong for a
            # command the owner approved character-for-character in the config file.
            std_id = self._standing_lookup((tool_input.get("command") or "").strip())
            if std_id:
                self._touch_standing(std_id)
                self.log({"event": "standing-used", "session": sid, "standing": std_id})
                self.jr("standing-used", plans=[std_id], result="allowed",
                        action={"kind": "standing", "tool": tool, "cmd": (tool_input.get("command") or "").strip()})
                return {"decision": "allow", "reason": ""}
        try:
            kind, detail = self.gate.classify(tool, tool_input)
        except Exception as e:                                   # a classifier crash must never let a change through
            self.gate.CHANGES.clear()
            kind, detail = "opaque", f"classifier error {type(e).__name__}"
        if kind in ("read", "talk"):
            return {"decision": "allow", "reason": ""}
        items = [(k, d, st) for k, d, st in self.gate.CHANGES] if tool == "Bash" and self.gate.CHANGES else [(kind, detail, None)]
        s = self.session(sid)
        # Requirement 2: several plans can be active at once; an item (one stage of a compound Bash command, as
        # go-gate already splits it) is allowed when AT LEAST ONE of them covers it ENTIRELY. covers() itself
        # never lets two plans' targets/actions add up to cover one call -- it is always asked about a single
        # plan, whole -- so this loop never unions pieces of different plans into one approval; it only lets
        # DIFFERENT stages of one already-split compound command be covered by different plans, which is the one
        # exception the task calls for ("sauf cas des actions multi-étapes déjà découpées par go-gate").
        active = self._purge(sid, s)
        used = []
        for k, d, st in items:
            cat = self.gate.category(tool, tool_input, k, d)
            known = self.tier0.match(st) if (tool == "Bash" and st and cat != "protected" and self.auto_mode != "off") else None
            if known:
                halted = bool(self.state.get("auto_halt"))
                act = {"kind": "call", "tool": tool, "category": cat, "shape": command_shape(tool, st, cat), "cmd": st,
                       "tier0": known}
                if self.auto_mode == "active" and not halted:
                    # Tier 0: a known read-only verb, in its exact shape. No card, no plan, no model.
                    self.log({"event": "tier0-allowed", "session": sid, "verb": known})
                    self.jr("allowed", result=f"allowed (tier 0: {known})", action=act, tier="0")
                    continue
                # observe (or halted): behaviour is unchanged, but the journal says what tier 0 would have done
                self.jr("tier0-would-allow", result=("halted by /stop: " if halted else "observe mode: ") + known,
                        action=act, tier="0")
            match, gaps = None, []
            call_t, call_why = self.tiers.call_tier(tool, st, cat, d)      # what this very call is, whatever the plan says
            for a_ in active:                       # one plan must cover the item ENTIRELY; the gaps explain why none did
                if a_.get("auto") and cat == "script":
                    gaps.append((a_, {"category": "script", "why": "an automatically approved plan covers a script only through "
                                                                   "/opt/agent-guardrails/bin/keeper-run, never `bash script.sh`"}))
                    continue
                if a_.get("auto") and call_t == 3:
                    # An automatically approved plan never covers a call that is irreversible, outbound, secret-related or
                    # unknown to the classifier: the final tier is the maximum of the declared scope and the real command.
                    gaps.append((a_, {"category": cat, "why": f"needs the human, not an automatic approval: {call_why}"}))
                    continue
                g_ = self.gate.coverage_gap(a_["plan"], tool, tool_input, cat, st)
                if g_ is None:
                    match = a_
                    break
                gaps.append((a_, g_))
            if match is None:
                ids = [a_["plan"].get("id") or "-" for a_ in active]
                self.log({"event": "denied" if self.cfg["mode"] == "block" else "would-deny", "session": sid,
                          "tool": tool, "category": cat, "shape": command_shape(tool, st, cat), "plans": ids})
                self.jr("denied" if self.cfg["mode"] == "block" else "would-deny", plans=ids,
                        result="denied" if self.cfg["mode"] == "block" else "allowed (observe mode)",
                        action={"kind": "call", "tool": tool, "category": cat, "shape": command_shape(tool, st, cat),
                                "cmd": st})
                if self.cfg["mode"] != "block":
                    return {"decision": "allow", "reason": ""}
                if active:
                    detail_gap = "; ".join(f"plan '{a_['plan'].get('id') or '-'}': {self.gate.describe_gap(g_, a_['plan'])}"
                                           for a_, g_ in gaps)
                    why = (f"keeper: this is a change ({cat}); no active plan covers it: {detail_gap}. Propose a plan "
                           "with keeper-propose, or check keeper-status.")
                    s["last_gap"] = {"text": detail_gap[:500], "at": self.now()}   # next proposal's card, once, if recent
                    self.save()
                else:
                    why = (f"keeper: this is a change ({cat}) and no approved plan covers it. Propose a plan with "
                           "keeper-propose; the human approves it on the keeper bot.")
                return {"decision": "deny", "reason": why}
            used.append(match["plan"].get("id"))
            self._touch_usage(match, cat, st, tool_input)
            self.jr("allowed", plans=[match["plan"].get("id")], result="allowed",
                    action={"kind": "call", "tool": tool, "category": cat, "shape": command_shape(tool, st, cat),
                            "cmd": st})
        self._usage_dirty = True                           # counters are written by the sweep and at each plan end, not per call
        self.log({"event": "allowed", "session": sid, "tool": tool, "plans": used})
        return {"decision": "allow", "reason": ""}

    def status(self, sid):
        """`keeper-status`: every active plan of this session (requirement 5), never the agent's free-form text.
        Also lists every currently-valid standing plan (design §2): an agent that wants to know what it can already
        do without proposing can read this instead of guessing."""
        now = self.now()
        active = [a for a in self._purge(str(sid or "no-session") if not self.cfg.get("shared_plans") else "shared",
                                         self.session(sid)) if a["expires"] > now]
        return {"active": [dict(a["plan"], expires_in_min=int((a["expires"] - now) / 60)) for a in active],
                "pending": bool(self.session(sid).get("pending")), "standing": self._standing_view()}

    # ----- plan status by fingerprint (keeper-propose --wait) ----------------------------------------------------
    # A read-only view of what decide() already decided, keyed by the plan's hash12 instead of a session. Exists so
    # a client can wait for a decision without re-running keeper-status itself. The vocabulary is closed to exactly
    # four words -- pending/approved/rejected/expired -- and "never proposed" / "ledger entry aged out" both answer
    # "expired" too: a fifth, distinguishable "unknown" would let a socket client tell those two apart and probe
    # for live fingerprints. Never includes the plan's text or scope (council constraint: only the state travels).
    PLAN_STATUS_RETENTION_SEC = 86400

    def _record_plan_status(self, h, state):
        """Called from decide() only (approve/reject/expired-on-decide), never from anything the socket drives: the
        ledger is write-once per outcome and has no path back to "pending", so a socket client can only ever learn
        of a decision decide() already made, never cause one. Bounded by age, not by a click: unlike used_nonces
        (bounded by count because a replay is cheap to attempt), a decision is written at most once per plan, so
        the only growth to bound here is time."""
        now = self.now()
        self.state["plan_status"] = {k: v for k, v in self.state["plan_status"].items()
                                      if now - v["at"] < self.PLAN_STATUS_RETENTION_SEC}
        self.state["plan_status"][h] = {"state": state, "at": now}

    def plan_status(self, h):
        """pending / approved / rejected / expired for a plan's hash12 -- never the plan itself. Read-only: it does
        not pop or mutate a pending entry even past its age limit, so it can never race decide()'s own, separate
        expiry check (which still applies when a late approval actually arrives)."""
        rec = self.state["plan_status"].get(h)
        if rec:
            return rec["state"]
        for s in self.state["sessions"].values():
            p = s.get("pending")
            if p and p["hash"][:12] == h:
                age = self.now() - p["proposed_at"]
                return "expired" if age > self.cfg["pending_max_age_min"] * 60 else "pending"
        return "expired"                                        # never proposed, or its ledger entry aged out

    # ----- human side (only reached from the bot) ---------------------------------------------------------------
    def is_owner(self, from_id, chat_id):
        """The owner, in the configured chat: the same test as decide() applies to buttons. A missing id or an unset
        owner never matches (a message without a sender must not look like an unconfigured owner)."""
        if from_id is None or self.cfg.get("owner_id") is None:
            return False
        if str(from_id) != str(self.cfg["owner_id"]):
            return False
        return not self.cfg.get("chat_id") or str(chat_id) == str(self.cfg["chat_id"])

    # Owner-only text commands (council of 12/10, after the first on-machine run of block mode): only REMOVE rights
    # (/stop) or READ state (/status, /plans, /help); approve/reject/mode stay button- or config-only, never a word
    # typed in a chat the agent cannot see but could in principle guess at. Checked after the single is_owner() gate
    # below, so every one of them is owner-and-configured-chat-only like /summary already was.
    COMMANDS = ("stop", "status", "plans", "summary", "auto", "help")        # order shown in Telegram's "/" menu

    def command(self, from_id, chat_id, text):
        """A text message sent to the bot. Only a known command from the owner is acted on; any other text (or a
        malformed/extra-argument form of a known one) is ignored. Returns the messages to send back, or None. Not
        reachable from the socket — handle_message() is the only caller."""
        if not isinstance(text, str):
            return None
        if not self.is_owner(from_id, chat_id):
            if text.startswith("/"):                          # a command attempt; the text itself is never logged
                self.log({"event": "command-from-stranger-ignored"})
            return None
        text = text.strip()
        # Requirement 5: /stop with no argument still revokes every plan (unchanged); /stop <id> revokes only the
        # named plan, active or pending, in every session (plans are not scoped to a session, see is_owner()'s
        # neighbour docstring on sessions not being a security boundary).
        m = re.fullmatch(r"/stop(?:@\w+)?(?:\s+([A-Za-z0-9_.-]{1,40}))?", text, re.I)
        if m:
            # Unlike /status and /plans below (reads, same no-lock precedent as /summary), this mutates self.state:
            # it must take the lock, exactly as decide()'s own stop branch does when the button is pressed instead.
            plan_id = m.group(1)
            with self.lock_scope("stop"):
                had = self._revoke_all(plan_id)
            if plan_id:
                return [self.msg("ans_stopped_one", id=plan_id) if had else self.msg("ans_nothing_active_one", id=plan_id)]
            return [self.msg("ans_stopped") if had else self.msg("ans_nothing_active")]
        m = re.fullmatch(r"/auto(?:@\w+)?(?:\s+(on))?", text, re.I)
        if m:
            with self.lock_scope("auto"):
                halted = bool(self.state.get("auto_halt"))
                if m.group(1) and halted:
                    self.state["auto_halt"] = False
                    self.save()
                    self.log({"event": "auto-resumed"})
                    self.jr("auto-resumed", result="resumed by the owner", identity={"actor": "owner-telegram"})
                    return [self.msg("ans_auto_resumed")]
            if m.group(1):
                return [self.msg("ans_auto_not_halted")]
            return [self.msg("ans_auto_status", mode=self.auto_mode, state=self.msg("auto_halted") if halted else self.msg("auto_running"))]
        if re.fullmatch(r"/status(?:@\w+)?", text, re.I):
            return self.status_report()
        m = re.fullmatch(r"/plans(?:@\w+)?(?:\s+(\d{1,2}))?", text, re.I)
        if m:
            n = min(max(int(m.group(1) or PLANS_DEFAULT), 1), PLANS_MAX)
            return self.plans(n)
        if re.fullmatch(r"/help(?:@\w+)?", text, re.I):
            return [self.help_text()]
        m = re.fullmatch(r"/(?:summary|resume)(?:@\w+)?(?:\s+(\d{1,2}))?", text, re.I)
        if not m:
            return None
        days = min(max(int(m.group(1) or SUMMARY_DAYS_DEFAULT), 1), SUMMARY_DAYS_MAX)
        # No lock: reading the log must never make the hook wait for it. The log is append-only.
        out = self.summary(days)
        try:
            self.log({"event": "summary-sent", "days": days})
        except OSError:                                       # the audit line is not worth losing the reply for
            pass
        return out

    def summary(self, days=SUMMARY_DAYS_DEFAULT):
        """The log summary as a list of messages, masked and cut below the Telegram limit."""
        try:
            text = render_summary(self.lang, tally(self.log_path, self.now() - days * 86400), days, self.cfg["mode"])
        except OSError:
            text = t(self.lang, "sum_unreadable")
        return split_message(mask_text(text))

    def status_report(self):
        """`/status`: a read-only snapshot, structured fields only — never the agent's free-form explanation text
        or the command it ran. Nothing here mutates state (an expired-but-not-yet-popped active plan is simply
        skipped, the same way it would stop covering a call in check())."""
        lines = [self.msg("status_title", mode=self.cfg["mode"])]
        active = []
        now = self.now()
        for sid, s in sorted(self.state["sessions"].items()):
            for act in sorted(s.get("active") or [], key=lambda a: a["plan"].get("id") or ""):
                if act["expires"] > now:
                    plan = act["plan"]
                    active.append(str(self.msg("status_active_line", session=sid, id=plan.get("id") or "-",
                                                actions=", ".join(plan["actions"]),
                                                targets=", ".join(plan["targets"]) or self.msg("card_any"),
                                                left=max(0, int((act["expires"] - now) / 60)))))
        lines += active if active else [self.msg("status_no_active")]
        pending = [s["pending"]["plan"].get("id") or "-" for _sid, s in sorted(self.state["sessions"].items())
                   if s.get("pending")]
        lines.append(self.msg("status_pending", n=len(pending), ids=", ".join(pending)) if pending
                     else self.msg("status_no_pending"))
        recent = len([t for t in self.state["proposals"] if t > self.now() - 3600])
        lines.append(self.msg("status_hourly", n=recent, limit=self.cfg["max_proposals_per_hour"]))
        if self.state.get("auto_halt") and self.auto_mode != "off":
            lines.append(self.msg("status_auto_halted"))
        standing = [str(self.msg("status_standing_line", id=p["id"], n=len(p["commands"]), days=p["expires_in_days"]))
                    for p in self._standing_view()]
        lines += standing if standing else [self.msg("status_no_standing")]
        return split_message(mask_text("\n".join(str(x) for x in lines)))

    def plans(self, n=PLANS_DEFAULT):
        """`/plans [n]`: the last n plan lifecycle events (proposed/approved/rejected/expired/revoked), with id,
        local time and outcome — the same bounded tail read, masking and splitting as /summary."""
        try:
            events = plan_events(self.log_path, n)
        except OSError:
            return split_message(t(self.lang, "sum_unreadable"))
        if not events:
            text = t(self.lang, "plans_empty")
        else:
            text = "\n".join([t(self.lang, "plans_title")] +
                              [t(self.lang, "plans_line", at=at or "-", id=pid,
                                 outcome=t(self.lang, "plans_outcome_" + outcome)) for at, pid, outcome in events])
        return split_message(mask_text(text))

    def help_text(self):
        """`/help`: every command, one line each, in the configured language."""
        return "\n".join(str(x) for x in [self.msg("help_title")] +
                          [self.msg(f"help_{name}") for name in self.COMMANDS])

    def msg(self, key, **kw):
        """A human message in the configured language, tagged with its key."""
        return Msg(t(self.lang, key, **kw), key)

    @contextlib.contextmanager
    def lock_scope(self, label):
        """Acquire self.lock, logging the wait only when it is itself slow enough to matter (13/10 timing work).
        `label` is who is now acquiring it (check/decide/stop below); `held_by` is a best-effort guess at who had
        it before (set without its own lock, so it can be stale by a few instructions — good enough for a log
        line, never relied on for correctness)."""
        t0, held_by = time.time(), self._lock_holder
        self.lock.acquire()
        waited = time.time() - t0
        if waited > LOCK_WAIT_LOG_THRESHOLD:
            self.log({"event": "keeper-lock-wait", "waited_s": round(waited, 3), "by": label, "held_by": held_by or "-"})
        self._lock_holder = label
        try:
            yield
        finally:
            self._lock_holder = None
            self.lock.release()

    def _revoke_all(self, plan_id=None):
        """Every active and pending plan of every session (council review 08/10: Stop is global, not per-card),
        or -- requirement 5 -- just the ones whose id is `plan_id`. Shared by the Stop button (decide()) and the
        `/stop` / `/stop <id>` text command — one revocation path, not two. As before plan_id=None, dropping a
        pending proposal never by itself counts towards `had`: the answer ("nothing was active") only ever
        speaks of ACTIVE plans, even though a pending one is always dropped too."""
        had = False
        for rsid, s in self.state["sessions"].items():
            if plan_id is None:
                for a in s.get("active") or []:
                    self._end_plan(rsid, a, "stopped", identity={"actor": "owner-telegram", "session": rsid})
                had = bool(s.pop("active", None)) or had
                s.pop("pending", None)
                continue
            active = s.get("active") or []
            keep = [a for a in active if a["plan"].get("id") != plan_id]
            if len(keep) != len(active):
                had = True
                for a in active:
                    if a["plan"].get("id") == plan_id:
                        self._end_plan(rsid, a, "revoked", identity={"actor": "owner-telegram", "session": rsid})
                s["active"] = keep
            pending = s.get("pending")
            if pending and pending["plan"].get("id") == plan_id:
                s.pop("pending", None)
        # A standing plan's id works with /stop too (design §2): disabled at once, persisted in standing_disabled.
        # This is the one runtime change the socket/Telegram side can make to a standing plan -- revoke, never
        # create or widen. Re-enabling one needs a root edit (removing it from standing_disabled, or restarting
        # without it in standing_disabled) -- not reachable from here, by design.
        if plan_id is not None and plan_id in self.standing:
            disabled = self.state.setdefault("standing_disabled", [])
            if plan_id not in disabled:
                disabled.append(plan_id)
                had = True
        self.save()
        if plan_id is None:                    # the emergency stop also halts automatic approval until the owner resumes it
            self.state["auto_halt"] = True
            self.save()
        self.log({"event": "revoked-all" if plan_id is None else "revoked-one", "plan": plan_id})
        self.jr("revoked-all" if plan_id is None else "revoked-one", plans=[plan_id] if plan_id else [],
                result="revoked" if had else "nothing was active", identity={"actor": "owner-telegram"},
                action={"kind": "plan"})
        return had

    def _activate(self, s, p, sid=None, auto=False):
        """Add p's plan to session `s`'s active list (requirements 3 and 4). A plan whose id matches one already
        active renews it in place (same slot, fresh hash/expiry) rather than adding a second entry. Otherwise it
        is appended; past the cap, the OLDEST active plan (by approval time, ties broken towards the one approved
        first) is dropped to make room -- the brand new entry, just appended, is never a candidate for that, so
        a fresh approval can never evict itself. Returns the dropped plan's id, or None (requirement 3: this is
        reported to both the human, in the return value callers turn into ans_approved_evicted, and the agent,
        which sees the current active ids in keeper-status and in the next denied call's reason)."""
        active = s.setdefault("active", [])
        new_id = p["plan"].get("id")
        if new_id is not None:
            for i, a in enumerate(active):
                if a["plan"].get("id") == new_id:
                    self._end_plan(sid, a, "renewed")
                    active[i] = self._new_entry(p, auto)
                    return None
        active.append(self._new_entry(p, auto))
        if len(active) > self.max_active_plans:
            oldest = min(range(len(active) - 1), key=lambda i: (active[i]["approved_at"], i))
            gone = active.pop(oldest)
            self._end_plan(sid, gone, "evicted")
            return gone["plan"].get("id") or "-"
        return None

    def decide(self, from_id, chat_id, data):
        """A button press. data = approve:<hash12>:<nonce> | reject:<hash12>:<nonce> | stop:<session>"""
        if str(from_id) != str(self.cfg["owner_id"]) or (self.cfg.get("chat_id") and str(chat_id) != str(self.cfg["chat_id"])):
            self.log({"event": "decision-from-stranger-ignored"})
            return self.msg("ans_not_owner")
        parts = data.split(":")
        if parts[0] == "stop":
            return self.msg("ans_stopped") if self._revoke_all() else self.msg("ans_nothing_active")
        if len(parts) != 3 or parts[0] not in ("approve", "approvefixed", "reject") or not re.fullmatch(r"[0-9a-f]{12}", parts[1]) \
                or not re.fullmatch(r"[0-9a-f]{16}", parts[2]):
            return self.msg("ans_malformed")
        action, h, nonce = parts
        if nonce in self.state["used_nonces"]:
            self.log({"event": "decision-replay-ignored"})
            return self.msg("ans_replay")
        for sid, s in self.state["sessions"].items():
            p = s.get("pending")
            if p and p["hash"][:12] == h and secrets.compare_digest(p["nonce"], nonce):
                self.state["used_nonces"] = (self.state["used_nonces"] + [nonce])[-1000:]
                s.pop("pending", None)
                if action == "reject":
                    self._record_plan_status(h, "rejected")
                    self.save()
                    self.log({"event": "rejected", "session": sid, "plan": p["plan"].get("id")})
                    self.jr("rejected", plans=[p["plan"].get("id")], result="rejected", identity={"actor": "owner-telegram", "session": sid},
                            action={"kind": "plan", "hash": h})
                    return self.msg("ans_rejected")
                if action == "approvefixed" and p["plan"].get("until_done"):
                    # the owner chose a fixed time instead of "until done": same scope, the default fixed duration
                    plan = {k: v for k, v in p["plan"].items() if k != "until_done"}
                    # never longer than the agent itself declared (a `max=30min` plan must not become 60 minutes)
                    plan["ttl"] = max(1, min(int(self.cfg["ttl_default_min"]), int(self.cfg["ttl_max_min"]), int(p["plan"]["ttl"])))
                    p = dict(p, plan=plan)
                if self.now() - p["proposed_at"] > self.cfg["pending_max_age_min"] * 60:
                    self._record_plan_status(h, "expired")
                    self.save()
                    self.log({"event": "approval-of-expired-plan-ignored", "session": sid, "plan": p["plan"].get("id")})
                    self.jr("approval-of-expired-plan-ignored", plans=[p["plan"].get("id")], result="ignored",
                            identity={"actor": "owner-telegram", "session": sid}, action={"kind": "plan", "hash": h})
                    return self.msg("ans_expired")
                evicted = self._activate(s, p, sid=sid)
                self._record_plan_status(h, "approved")
                self.save()
                self.log({"event": "approved", "session": sid, "plan": p["plan"].get("id"), "hash": h,
                          "evicted": evicted})
                self.jr("approved", plans=[p["plan"].get("id")], result=("until done, at most " if p["plan"].get("until_done") else "active for ") + f"{p['plan']['ttl']} min",
                        identity={"actor": "owner-telegram", "session": sid},
                        action={"kind": "plan", "hash": h, "actions": list(p["plan"].get("actions") or []),
                                "targets": [mask_text(t)[:80] for t in (p["plan"].get("targets") or [])][:20],
                                "ttl": p["plan"]["ttl"], "until_done": bool(p["plan"].get("until_done"))})
                if evicted:
                    # A visible lifecycle event of its own (requirement 3: never silently), under the dropped
                    # plan's own id, so /plans shows it as "revoked" without having to parse the approval's
                    # "evicted" field.
                    self.log({"event": "plan-evicted", "session": sid, "plan": evicted,
                              "replaced_by": p["plan"].get("id")})
                    self.jr("plan-evicted", plans=[evicted], result=f"replaced by {p['plan'].get('id')}",
                            identity={"actor": "keeperd", "session": sid}, action={"kind": "plan"})
                    return self.msg("ans_approved_done_evicted" if p["plan"].get("until_done") else "ans_approved_evicted",
                                    ttl=p["plan"]["ttl"], evicted=evicted)
                return self.msg("ans_approved_done" if p["plan"].get("until_done") else "ans_approved", ttl=p["plan"]["ttl"])
        self.log({"event": "decision-unknown-plan-ignored"})
        return self.msg("ans_unknown")


    # ----- reviewers (docs/design-tiered-approval.md, section 4) ------------------------------------------------
    def start_review(self, sid, phash, active):
        threading.Thread(target=self.run_review, args=(sid, phash, active), daemon=True).start()

    def _opinion(self, res):
        return {"kind": res.get("kind"), "verdict": res.get("verdict"), "reasons": res.get("reasons"),
                "models": res.get("models"), "tokens": res.get("tokens"), "sent": res.get("sent"), "error": res.get("error")}

    def run_review(self, sid, phash, active):
        """Ask the reviewer about the pending plan `phash`, from a thread (the network call never holds the lock).
        observe (`active` False): only record the opinion; the card already went out and nothing else changes.
        active: an approved tier 1 or 2 plan is activated, after the journal confirmed the record; anything else (refuse,
        escalate, error, a tier 3 plan, a halt, a failed journal write) gets the card, with the opinion attached."""
        with self.lock_scope("review-prep"):
            p = (self.state["sessions"].get(str(sid or "no-session")) or {}).get("pending")
            if not p or p["hash"] != phash:                       # replaced or dropped before the question was even asked
                self.jr("review-dropped", plans=[], result="the plan was no longer pending, nothing was sent",
                        identity={"actor": "keeperd", "session": sid})
                return
            plan, tier, why, text = p["plan"], p["tier"], p["tier_reasons"], p.get("text")
        res = self.reviewer.review(tier, plan, why, text)
        op = self._opinion(res)
        plan_id = plan.get("id")
        notify = None
        with self.lock_scope("review-done"):
            s = self.session(sid)
            p = s.get("pending")
            if not p or p["hash"] != phash:                       # decided, replaced or stopped meanwhile: nothing to do
                self.jr("review-dropped", plans=[plan_id], tier=str(tier), opinion=op, result="the plan was no longer pending",
                        identity={"actor": "keeperd", "session": sid})
                return
            self.log({"event": "review", "session": sid, "plan": plan_id, "verdict": res.get("verdict"), "tier": tier})
            ident = {"actor": "reviewer-" + str(res.get("kind")), "session": sid}
            if not active:
                self.jr("review-observed", plans=[plan_id], tier=str(tier), opinion=op, identity=ident,
                        result=f"observe mode: would have {res.get('verdict')}"
                               + (" (approve)" if self.reviewer.approves(tier, res) else ""))
                return
            halted = bool(self.state.get("auto_halt")) or self.auto_mode != "active"
            if self.reviewer.approves(tier, res) and not halted:
                recorded = self.jr("approved", plans=[plan_id], tier=str(tier), opinion=op, identity=ident,
                                   result=f"approved automatically (tier {tier}, {res.get('kind')})",
                                   action={"kind": "plan", "hash": phash[:12], "actions": list(plan.get("actions") or []),
                                           "targets": [mask_text(t)[:80] for t in (plan.get("targets") or [])][:20],
                                           "ttl": plan["ttl"], "until_done": bool(plan.get("until_done"))})
                if recorded:                                       # no automatic approval without a durable record of it
                    s.pop("pending", None)
                    evicted = self._activate(s, p, sid=sid, auto=True)
                    self._record_plan_status(phash[:12], "approved")
                    self.save()
                    self.log({"event": "approved", "session": sid, "plan": plan_id, "hash": phash[:12], "evicted": evicted,
                              "auto": True})
                    self.notice = self.msg("ans_auto_approved", id=plan_id or "-", tier=tier,
                                           ttl=plan["ttl"], kind=res.get("kind"))
                    notify = ("notice", self.notice)
                else:
                    res = dict(res, verdict="escalate", reasons=["the journal could not record the approval"] + res["reasons"])
                    op = self._opinion(res)
            else:
                self.jr("review-escalated", plans=[plan_id], tier=str(tier), opinion=op, identity=ident,
                        result="sent to the human: " + ("halted" if halted else str(res.get("verdict"))))
            if notify is None:
                p["opinion"] = op
                self.save()
                notify = ("card", (sid, p))
        try:                                                       # network, outside the lock
            if notify[0] == "notice":
                self.notify.send(notify[1])
            else:
                self.notify.send_plan(*notify[1])
        except Exception as e:
            self.log({"event": "telegram-error", "error": type(e).__name__})


# ---------------------------------------------------------------------------------------------------------------
# Telegram: the keeper bot. Only keeperd holds its token, so only keeperd reads its updates.
# ---------------------------------------------------------------------------------------------------------------
class TelegramBot:
    # Overridable in-process only (council of 11/10's block-mode dry run): never a config key, env var or argument,
    # so nothing the agent or a config file controls can redirect this. Production keeps the real values.
    API_BASE = "https://api.telegram.org"
    DEFAULT_TIMEOUT = 40
    # send_plan() runs from serve()'s handler while a hook is still blocked reading the socket reply (its own
    # timeout there is 10 s, see keeper_client.py's ask() and serve()'s connection.settimeout). A Telegram that
    # hangs must give up and let the handler reply BEFORE that 10 s, or the client times out first, reports
    # "daemon not reachable" (wrong: the daemon answered, just late), and the handler's reply then lands on a
    # closed socket. Must stay well under that 10 s (owner review, 11/10).
    HOOK_WAIT_TIMEOUT = 5
    # register_commands() runs once at daemon startup, nowhere near a hook. Kept short anyway (12/10): a slow or
    # unreachable Telegram must not delay the daemon's own serve() loop by more than a few seconds.
    MENU_TIMEOUT = 5
    # getUpdates' own long poll (13/10, chasing the reported lag). Named, but left at their long-standing values:
    # urlopen() opens a fresh connection per call (confirmed: no pooling to go stale between polls, see the report),
    # and nothing in reading api()/urllib shows the client timeout keeping a half-open connection alive past what
    # Telegram's own `timeout` already bounds. A shorter pair (e.g. 10/15) would recover from a stuck poll sooner,
    # at the cost of more requests when idle; left as-is since that trade-off could not be shown to help here.
    GETUPDATES_SERVER_TIMEOUT = 30
    GETUPDATES_CLIENT_TIMEOUT = 40
    # poll()'s own retry pacing.
    POLL_IDLE_RETRY_SECONDS = 1        # an idle long poll dropped: retry at once, no update was ever at risk
    POLL_ERROR_RETRY_SECONDS = 5       # a real network hiccup: back off a little before trying again
    # getUpdates answers 409 Conflict when another poller (a leftover process, a second instance) holds the same
    # bot token's long poll — the usual silent cause of "the bot ignores me". Back off longer than a plain error:
    # retrying fast just trades places with the other poller instead of letting it finish and go away.
    POLL_CONFLICT_BACKOFF_SECONDS = 30
    # Owner review of PR #10 (13/10): item 2 made the offset advance only after a successful decide()/command(),
    # so a crash retries the SAME update next poll instead of skipping it. That is right for a transient failure,
    # but an update that raises on EVERY attempt (a bug on a malformed field) would then retry forever, stalling
    # every later update — including an Approve or /stop — behind it until the daemon is restarted. A few retries
    # still happen (a real transient hiccup gets its normal retry), then it is dropped.
    MAX_UPDATE_RETRIES = 3

    def __init__(self, cfg):
        self.cfg = cfg
        self.lang = norm_lang(cfg.get("lang"))
        with open(cfg["bot_token_file"]) as f:
            self.token = f.read().strip()
        self.offset = 0
        self.log_fn = None                                     # set to keeper.log by main(), once keeper exists
        # update_id -> consecutive failure count (13/10). Bounded by construction, not by an explicit cap: a
        # failing update blocks every later one from ever being attempted (same offset, same batch), so at most
        # one entry is ever "live" in practice; cleared on success or once dropped, never left to accumulate.
        self._fail_counts = {}

    def api(self, method, payload, timeout=None):
        timeout = self.DEFAULT_TIMEOUT if timeout is None else timeout
        req = urllib.request.Request(f"{self.API_BASE}/bot{self.token}/{method}",
                                     json.dumps(payload).encode(), {"Content-Type": "application/json"})
        t0 = time.time()
        try:
            result = json.load(urllib.request.urlopen(req, timeout=timeout))
        except urllib.error.HTTPError as e:
            self._log_api_timing(method, time.time() - t0, f"http-{e.code}")
            raise
        except (TimeoutError, socket.timeout):
            self._log_api_timing(method, time.time() - t0, "timeout")
            raise
        except Exception as e:
            self._log_api_timing(method, time.time() - t0, type(e).__name__)
            raise
        self._log_api_timing(method, time.time() - t0, "ok")
        return result

    def _log_api_timing(self, method, duration, outcome):
        """telegram-api-slow (13/10 timing work): only when it took more than API_SLOW_LOG_THRESHOLD or failed, to
        keep the log small. No behaviour change: api() still raises exactly what it always raised."""
        if (outcome != "ok" or duration > API_SLOW_LOG_THRESHOLD) and self.log_fn:
            try:
                self.log_fn({"event": "telegram-api-slow", "method": method, "duration_s": round(duration, 3),
                             "outcome": outcome})
            except Exception:
                pass

    def send_plan(self, sid, p):
        text, kb = render_plan_card(self.lang, p)
        self.api("sendMessage", {"chat_id": self.cfg["chat_id"], "text": text, "reply_markup": kb},
                 timeout=self.HOOK_WAIT_TIMEOUT)

    def send(self, text):
        self.api("sendMessage", {"chat_id": self.cfg["chat_id"], "text": text[:4000]})

    def register_commands(self):
        """Telegram's "/" menu, scoped to the configured chat only (`BotCommandScopeChat`): a stranger who finds
        the bot must never see these. Call site (main()) treats any failure as non-fatal and logs the error type
        only; never called at all without a configured chat_id."""
        if not self.cfg.get("chat_id"):
            return
        commands = [{"command": name, "description": t(self.lang, f"cmd_desc_{name}")} for name in Keeper.COMMANDS]
        self.api("setMyCommands", {"commands": commands, "scope": {"type": "chat", "chat_id": self.cfg["chat_id"]}},
                 timeout=self.MENU_TIMEOUT)

    def fetch_updates(self):
        """One long poll. `message` is asked for so the owner can send `/summary`; keeper.command() acts on nothing else."""
        r = self.api("getUpdates", {"offset": self.offset, "timeout": self.GETUPDATES_SERVER_TIMEOUT,
                                     "allowed_updates": ["callback_query", "message"]},
                     timeout=self.GETUPDATES_CLIENT_TIMEOUT)
        return r.get("result", [])

    def _safe_api(self, method, payload):
        """A Telegram follow-up call (the confirmation toast, dropping the buttons): must never hide the others,
        never propagate out of handle_update() and cost poll() a 5s sleep over a purely cosmetic failure (13/10 —
        this is what made a late click look like nothing happened: answerCallbackQuery can fail on its own, e.g.
        HTTP 400 "query is too old", well after the decision was already applied). api() already logs the failure
        itself (telegram-api-slow); nothing more to record here."""
        try:
            self.api(method, payload)
        except Exception:
            pass

    def _safe_send(self, text):
        try:
            self.send(text)
        except Exception:
            pass

    def handle_update(self, keeper, u, got_at=None):
        # telegram-update (13/10 timing work): lag_s is Telegram's own delay (message "date") when known, else how
        # long this update sat in an already-fetched batch before its turn; handled_s is everything below, follow-up
        # calls included, so a slow answerCallbackQuery/editMessageReplyMarkup/send shows up here too.
        t_start = time.time()
        cq = u.get("callback_query")
        msg_in = u.get("message") if not cq else None
        lag = (t_start - msg_in["date"]) if (isinstance(msg_in, dict) and isinstance(msg_in.get("date"), (int, float))) \
            else (t_start - got_at if got_at is not None else None)
        uid = u["update_id"]
        # Offset semantics (13/10, after the owner reported a lag the buttons never showed any sign of): an update
        # must never be applied twice (decide()'s nonce already makes a replay harmless, and /stop is idempotent)
        # and never lost. So the offset advances right after the state-mutating call below has mutated AND saved
        # (never before it — a crash inside decide()/command() must retry the SAME update next poll, not skip it
        # forever), and never only after the cosmetic follow-ups (a crash there must not re-apply an already-applied
        # decision on the next poll either).
        try:
            try:
                if not cq:
                    self.handle_message(keeper, u.get("message"))
                    self.offset = uid + 1
                    self._fail_counts.pop(uid, None)
                    return
                with keeper.lock_scope("decide"):
                    out = keeper.decide((cq.get("from") or {}).get("id"),
                                        (cq.get("message") or {}).get("chat", {}).get("id"), cq.get("data", ""))
                self.offset = uid + 1
                self._fail_counts.pop(uid, None)
                self._safe_api("answerCallbackQuery", {"callback_query_id": cq["id"], "text": out[:180]})
                msg = cq.get("message") or {}
                if msg and out.key not in IGNORED:              # one decision per message: drop the buttons
                    self._safe_api("editMessageReplyMarkup", {"chat_id": msg["chat"]["id"],
                                                               "message_id": msg["message_id"], "reply_markup": {}})
                    self._safe_send(out)
            except Exception as e:
                # A poison update (owner review of PR #10, 13/10): this one raises on every attempt, not just a
                # transient hiccup. Retry a few times — the offset still hasn't moved, exactly as a real transient
                # failure is retried today — then give up on it specifically and move the offset past it, so it
                # cannot stall every later update (an Approve, a /stop) behind it forever. Never the message text.
                fails = self._fail_counts.get(uid, 0) + 1
                if fails < self.MAX_UPDATE_RETRIES:
                    self._fail_counts[uid] = fails
                    raise
                self._fail_counts.pop(uid, None)
                self.offset = uid + 1
                keeper.log({"event": "telegram-update-dropped", "update_id": uid, "error": type(e).__name__})
        finally:
            keeper.log({"event": "telegram-update", "kind": "callback" if cq else "message",
                        "lag_s": None if lag is None else round(lag, 3), "handled_s": round(time.time() - t_start, 3)})

    def handle_message(self, keeper, m):
        """A text message. keeper.command() answers only the owner's known commands; the reply goes to the
        configured chat. Does not own `self.offset`: handle_update() advances it right after this returns."""
        if not isinstance(m, dict):
            return
        replies = keeper.command((m.get("from") or {}).get("id"), (m.get("chat") or {}).get("id"), m.get("text"))
        for text in replies or []:
            self._safe_send(text)

    def poll(self, keeper):
        while True:
            try:
                updates = self.fetch_updates()
                got_at = time.time()                                # 13/10: "the poll returned", for callback lag
                for u in updates:
                    self.handle_update(keeper, u, got_at)
            except (TimeoutError, socket.timeout):                  # an idle long poll that dropped: retry at once
                keeper.log({"event": "telegram-poll-timeout"})      # the offset only moves on success, so no update is lost
                time.sleep(self.POLL_IDLE_RETRY_SECONDS)
            except urllib.error.HTTPError as e:
                if e.code == 409:                                   # another poller on this same bot token (13/10):
                    keeper.log({"event": "telegram-poll-conflict"})  # the usual silent cause of "the bot ignores me"
                    time.sleep(self.POLL_CONFLICT_BACKOFF_SECONDS)
                else:
                    keeper.log({"event": "telegram-error", "error": type(e).__name__})
                    time.sleep(self.POLL_ERROR_RETRY_SECONDS)
            except Exception as e:                                  # network hiccup: retry, never crash the daemon
                keeper.log({"event": "telegram-error", "error": type(e).__name__})
                time.sleep(self.POLL_ERROR_RETRY_SECONDS)


# ---------------------------------------------------------------------------------------------------------------
# Socket: only the agent's user may talk to keeperd, checked by the kernel (peer credentials).
# ---------------------------------------------------------------------------------------------------------------
def peer_uid(conn):
    if sys.platform == "darwin":
        data = conn.getsockopt(0, 0x001, 76)                      # SOL_LOCAL, LOCAL_PEERCRED -> struct xucred
        return struct.unpack_from("II", data)[1]
    data = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
    return struct.unpack("iII", data)[1]


def serve(keeper, cfg, ready=None):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(10)                             # a silent client cannot hold a thread
            try:
                uid = peer_uid(self.connection)
            except OSError:
                uid = None
            try:
                line = self.rfile.readline(1_000_000)
                req = json.loads(line)
                if not isinstance(req, dict):
                    raise ValueError
            except (ValueError, OSError):
                return self.reply({"error": "bad request"})
            if uid not in cfg["agent_uids"]:                            # empty list = nobody (fail closed)
                keeper.log({"event": "socket-peer-refused", "uid": uid})
                return self.reply({"decision": "deny", "reason": "keeper: unknown client"})
            if req.get("op") == "status":
                # keeper-propose --wait polls this instead of re-running keeper-status: by fingerprint only, never
                # the plan itself. Same peer check as "check" above; no lock_scope label needed, the read is brief.
                h = req.get("hash")
                if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{12}", h):
                    return self.reply({"error": "bad hash"})
                with keeper.lock_scope("status"):
                    state = keeper.plan_status(h)
                return self.reply({"state": state})
            if req.get("op") == "run-check":
                return self.reply(keeper.run_check(req, peer_uid=uid))
            if req.get("op") == "session-end":
                with keeper.lock_scope("session-end"):
                    keeper.session_end(req.get("session"), peer_uid=uid)
                return self.reply({"ok": True})
            if req.get("op") == "observe":
                with keeper.lock_scope("observe"):
                    keeper.observe(req.get("session"), str(req.get("tool", "")), str(req.get("response", ""))[:20000])
                return self.reply({"ok": True})
            if req.get("op") != "check" or not isinstance(req.get("input") or {}, dict):
                return self.reply({"error": "unknown op"})
            # Lock audit (13/10, chasing the reported lag): check() runs the go-gate classifier, which is slower
            # than a plain state mutation on a long command — but it must stay INSIDE this scope, not narrowed to
            # just the save(): classify() keeps its working state (CHANGES, KNOWN_VARS, CWD) as go-gate module
            # globals, not per-call locals, and those are shared by every concurrent hook request against this one
            # `self.gate` object. Without the lock, two simultaneous proposals could corrupt each other's
            # classification. Making that safe would mean changing go-gate itself, out of scope here. send_plan()
            # below (the actual network call) already runs after this scope ends, not inside it; propose() has no
            # lock site of its own, it runs inside this same one.
            actor = req.get("actor")                            # an optional, root-set tag (see keeper_client.py)
            with keeper.lock_scope("check"):
                out = keeper.check(req.get("session"), str(req.get("tool", "")), req.get("input") or {},
                                   req.get("cwd"), actor if isinstance(actor, str) else None, peer_uid=uid)
            note = out.pop("_notify", None)
            rv = out.pop("_review", None)
            if rv:
                keeper.start_review(*rv)
            # Dry run (11/10): send_plan() used to run AFTER the reply, so the agent was told "sent to the human"
            # even when Telegram was down and nothing reached them. Attempted first; the reason is rewritten only
            # on failure, so a working send still says exactly what it said before.
            if note:
                try:
                    keeper.notify.send_plan(*note)
                except Exception as e:
                    keeper.log({"event": "telegram-error", "error": type(e).__name__})
                    out["reason"] = ("keeper: could not reach Telegram to send the plan for approval; the proposal "
                                      "was recorded, retry once it answers again.")
            self.reply(out)

        def reply(self, obj):
            self.wfile.write((json.dumps(obj) + "\n").encode())

    path = cfg["socket"]
    if os.path.exists(path):
        os.unlink(path)
    old = os.umask(0o117)
    try:
        srv = socketserver.ThreadingUnixStreamServer(path, Handler)
    finally:
        os.umask(old)
    if cfg.get("client_group"):                                    # the agent's group; _keeper is a member of it
        import grp
        os.chown(path, -1, grp.getgrnam(cfg["client_group"]).gr_gid)
    os.chmod(path, 0o660)
    if ready:
        ready.set()                                                # bound and listening (used by the tests)
    srv.serve_forever()


def load_config(path=None):
    cfg = dict(DEFAULTS)
    p = path or os.environ.get("KEEPER_CONFIG", "/etc/keeper/config.json")
    with open(p) as f:
        cfg.update(json.load(f))
    for k in ("wait_max_sec", "hook_timeout_sec"):
        if isinstance(cfg[k], bool) or not isinstance(cfg[k], int) or cfg[k] < 0:
            raise ValueError(f"config: {k} must be a non-negative integer (seconds)")
    if cfg["wait_max_sec"] > effective_wait_max(cfg):
        print(f"keeperd: wait_max_sec={cfg['wait_max_sec']} does not fit under hook_timeout_sec={cfg['hook_timeout_sec']} "
              f"(needs {HOOK_TIMEOUT_MARGIN_SEC}s of margin): --wait is clamped to {effective_wait_max(cfg)}s. A hook killed "
              "by its timeout does not block the tool call.", file=sys.stderr)
    return cfg


def summary_cli(args):
    """`keeper-summary [days]`, run by root on the keeper's machine: the same masked summary as /summary, printed locally.
    Refused to anyone else: the log is private to the keeper user and must never be readable by the agent. Do not run it
    inside an agent session either: its output would then be in front of the agent."""
    if os.geteuid() != 0:
        print("keeper-summary: run it as root (sudo keeper-summary [days])", file=sys.stderr)
        return 2
    if len(args) > 1 or (args and not re.fullmatch(r"\d{1,2}", args[0])):
        print("usage: keeper-summary [days 1-30]", file=sys.stderr)
        return 2
    days = min(max(int(args[0]) if args else SUMMARY_DAYS_DEFAULT, 1), SUMMARY_DAYS_MAX)
    cfg = load_config()
    try:
        st = tally(os.path.join(cfg["state_dir"], "log.jsonl"), time.time() - days * 86400)
    except OSError as e:
        print(f"keeper-summary: cannot read the log ({type(e).__name__})", file=sys.stderr)
        return 1
    print(mask_text(render_summary(norm_lang(cfg.get("lang")), st, days, cfg["mode"])))
    return 0


SWEEP_INTERVAL_SEC = 30


def sweep_loop(keeper):
    """Ends the plans whose time is up even when the agent makes no call, so the end (and what the plan covered) is
    recorded when it happens. Never raises out of the thread."""
    while True:
        time.sleep(SWEEP_INTERVAL_SEC)
        try:
            with keeper.lock_scope("sweep"):
                keeper.sweep()
        except Exception as e:
            keeper.log({"event": "sweep-error", "error": type(e).__name__})


def journal_verify_cli(args):
    """`keeper-journal verify`, run by root: re-reads the whole journal and checks its chain. Root only, like the summary:
    the journal is private to the keeper user and its content must never be in front of the agent (it prints a count and,
    on failure, a line number, never a record)."""
    if os.geteuid() != 0:
        print("keeper-journal: run it as root (sudo keeper-journal verify)", file=sys.stderr)
        return 2
    if args and args[0] == "report" and len(args) <= 2 and (len(args) == 1 or re.fullmatch(r"\d{1,2}", args[1])):
        days = min(max(int(args[1]) if len(args) == 2 else 7, 1), 90)
        try:
            r = load_journal_module().report(os.path.join(load_config()["state_dir"], "journal.jsonl"), days)
        except OSError as e:
            print(f"keeper-journal: cannot read the journal ({type(e).__name__})", file=sys.stderr)
            return 1
        print(f"journal report, last {days} day(s): {r['records']} records (counts only; no plan, target or reason is printed)")
        for tier in sorted(r["observed"]):
            print(f"  observed, tier {tier}: " + ", ".join(f"{k} {n}" for k, n in sorted(r["observed"][tier].items())))
        for tier in sorted(r["auto_approved"]):
            print(f"  approved automatically, tier {tier}: {r['auto_approved'][tier]}")
        for tier in sorted(r["escalated"]):
            print(f"  sent to the human after review, tier {tier}: {r['escalated'][tier]}")
        print(f"  tier 0: would allow {r['tier0_would_allow']}, allowed {r['tier0_allowed']}")
        return 0
    if args != ["verify"]:
        print("usage: keeper-journal verify | report [days]", file=sys.stderr)
        return 2
    cfg = load_config()
    ok, n, why = load_journal_module().verify(os.path.join(cfg["state_dir"], "journal.jsonl"))
    print(f"journal OK: {n} records, chain intact" if ok else f"journal BROKEN after {n} valid records: {why}")
    return 0 if ok else 1


def main():
    if sys.argv[1:2] == ["--journal"]:
        sys.exit(journal_verify_cli(sys.argv[2:]))
    if sys.argv[1:2] == ["--summary"]:
        sys.exit(summary_cli(sys.argv[2:]))
    cfg = load_config(sys.argv[1] if len(sys.argv) > 1 else None)
    bot = TelegramBot(cfg)
    keeper = Keeper(cfg, bot)
    bot.log_fn = keeper.log                                     # 13/10: api()'s own slow/failed-call timing
    threading.Thread(target=bot.poll, args=(keeper,), daemon=True).start()
    threading.Thread(target=sweep_loop, args=(keeper,), daemon=True).start()
    try:
        bot.send(startup_message(keeper.lang, cfg["mode"]))
    except Exception:
        keeper.log({"event": "telegram-error-at-start"})
    try:
        bot.register_commands()
    except Exception as e:                                  # never worth delaying or failing startup over
        keeper.log({"event": "commands-menu-failed", "error": type(e).__name__})
    serve(keeper, cfg)


if __name__ == "__main__":
    main()
