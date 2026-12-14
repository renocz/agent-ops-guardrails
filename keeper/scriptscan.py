#!/usr/bin/env python3
"""keeper scriptscan: deterministic checks on a shell script's bytes, before any model is asked (docs/design-tiered-approval.md, section 5).

`scan(text, gate, allowed_programs)` answers one question: can this script be judged from what it contains?

  dynamic dependency  code fetched or evaluated at run time, or a file that was not read: `eval`, `source`, `curl | sh`, a command name
                      taken from a variable or a substitution, `bash other.sh`, `./tool`, `ssh host` with a file as standard input,
                      an environment change that redirects programs (PATH, LD_*, ...), a script that reads its own path.
                      Reading a DATA file (a compose file, a configuration) is not one.
  programs            the programs it calls, by name, on this machine AND on the target of an `ssh host '...'` (the literal remote
                      command). Each must be on the owner's `allowed_programs` list (a bare name, or an absolute path for a program
                      called by path); anything else is `outside`. An empty list means every program is outside: nothing is
                      approved automatically until the owner writes the list.

Anything it cannot understand is treated as dynamic (fail closed). It is a heuristic, not a proof: a shell is a complicated language.
Standard library only. Python 3.9+.
"""
import re, shlex

MAX_BYTES = 200 * 1024
FLOW = {"if", "then", "else", "elif", "fi", "while", "until", "do", "done", "case", "esac", "in", "for", "select", "function", "{", "}",
        "(", ")", "!", ";;", "time"}
BUILTINS = {"cd", "echo", "printf", "test", "[", "[[", "set", "export", "read", "return", "exit", "true", "false", "shift", "local",
            "wait", "pwd", ":", "unset", "getopts", "type", "readonly", "declare", "let", "break", "continue", "umask", "sleep"}
DYNAMIC_BUILTINS = {"eval", "source", ".", "command", "builtin", "trap", "alias", "enable", "hash"}
INTERPRETERS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "python", "python3", "perl", "ruby", "node", "php", "lua", "awk"}
WRAPPER_VALUE = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U"}, "env": {"-u", "-C"}, "nice": {"-n"}, "ionice": {"-c", "-n", "-p"},
                 "stdbuf": {"-i", "-o", "-e"}, "timeout": {"-k", "-s"}, "xargs": {"-n", "-I", "-L", "-P", "-d", "-E", "-s", "-a"},
                 "nohup": set(), "exec": {"-a"}}
WRAPPERS = set(WRAPPER_VALUE)
DANGEROUS_ENV = re.compile(r"^(?:PATH|IFS|BASH_ENV|ENV|SHELLOPTS|PS4|CDPATH|LD_[A-Z_]+|DYLD_[A-Z_]+|PYTHON[A-Z_]*|GIT_[A-Z_]+|SSH_ASKPASS|"
                           r"LANG|LC_[A-Z_]+|NODE_OPTIONS|PERL5?[A-Z]*|RUBY[A-Z]*)$")
SSH_FLAGS = set("46AaCfgKkMNnqsTtVvXxYy")
SSH_VALUE = set("bcDEeFIiJLlmOopQRSWw")
SSH_EXEC_OPTION = re.compile(r"(?i)ProxyCommand|LocalCommand|PermitLocalCommand|KnownHostsCommand|Include|Match")
OWN_PATH = re.compile(r"\$0\b|\$\{0\b|BASH_SOURCE|\$\{?BASH_ARGV0")
HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
FUNC_DEF = re.compile(r"(?m)^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\)")
ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=")


def _strip_heredocs(text):
    """(code without heredoc bodies, [(body, quoted)]): a body is data for its command, but an UNQUOTED one is expanded by the shell."""
    out, bodies, lines, i = [], [], text.split("\n"), 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        for quote, d in HEREDOC.findall(line):
            body = []
            while i < len(lines) and lines[i].strip() != d:
                body.append(lines[i])
                i += 1
            i += 1
            bodies.append(("\n".join(body), bool(quote)))
    return "\n".join(out), bodies


class _Result:
    def __init__(self):
        self.dynamic, self.programs, self.remote = [], set(), set()

    def dyn(self, why):
        if why not in self.dynamic:
            self.dynamic.append(why)


SUBST = "__SUBST__"


def _blank_substitutions(s):
    """`$( … )`, `<( … )`, `>( … )` and backticks replaced by a placeholder, after the inner commands were judged on their own: what is
    left is the command line as the shell sees it around them. A command word that IS a substitution stays visible as the placeholder."""
    out, i = [], 0
    while i < len(s):
        if s[i:i + 2] in ("$(", "<(", ">("):
            depth, k = 1, i + 2
            while k < len(s) and depth:
                depth += {"(": 1, ")": -1}.get(s[k], 0)
                k += 1
            out.append(SUBST)
            i = k
        elif s[i] == "`":
            k = s.find("`", i + 1)
            if k < 0:
                out.append(s[i:])
                break
            out.append(SUBST)
            i = k + 1
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def _note(res, name, remote):
    (res.remote if remote else res.programs).add(name)


def _skip_ssh_options(toks):
    """(host index, [dynamic reasons]) in tokens after `ssh`; (None, ...) when there is no host."""
    i, why = 0, []
    while i < len(toks):
        t = toks[i]
        if not t.startswith("-") or t == "-":
            return i, why
        flag = t[1:2]
        if flag in SSH_VALUE:
            val = t[2:] or (toks[i + 1] if i + 1 < len(toks) else "")
            i += 1 if t[2:] else 2
            if flag == "F" or (flag == "o" and SSH_EXEC_OPTION.search(val)) or flag == "J":
                why.append("an ssh option that runs a program or reads a configuration file")
        elif all(c in SSH_FLAGS for c in t[1:]):
            i += 1
        else:
            why.append("an ssh option this scan does not know")
            i += 1
    return None, why


def _command(toks, res, gate, depth, remote=False, stdin_redirect=False):
    """One simple command (tokens, redirections already removed)."""
    while toks and ASSIGN.match(toks[0]):
        name = ASSIGN.match(toks[0]).group(1)
        if DANGEROUS_ENV.match(name):
            res.dyn(f"sets {name}")
        toks = toks[1:]
    if not toks:
        return
    w, rest = toks[0], toks[1:]
    if w in DYNAMIC_BUILTINS:
        res.dyn(f"`{w}` loads or evaluates code at run time")
        return
    if w in BUILTINS or w in FLOW:
        return
    if SUBST in w or re.search(r"[$`*?\[\]{}~]", w) or w.startswith(("-", "<", ">")):
        res.dyn("a command name taken from a variable, a substitution or a pattern")
        return
    base = w.rsplit("/", 1)[-1]
    if base in INTERPRETERS:
        if "-c" in rest:
            k = rest.index("-c")
            code = rest[k + 1] if k + 1 < len(rest) else ""
            if depth >= 3 or re.search(r"[$`]", code) or base not in {"sh", "bash", "dash", "zsh", "ksh", "ash"}:
                res.dyn(f"`{base} -c` with code this scan cannot read as a literal shell command")
            else:
                _script(code, res, gate, depth + 1, remote)
        else:
            res.dyn(f"`{base}` runs code from a file, a pipe or standard input that was not read")
        _note(res, base, remote)
        return
    if base == "ssh" and not remote:
        k, why = _skip_ssh_options(rest)
        for x in why:
            res.dyn(x)
        _note(res, "ssh", remote)
        if stdin_redirect:
            res.dyn("`ssh` with a file as standard input: that file is not read (give it to keeper-run on its standard input)")
        if k is None or k + 1 >= len(rest):
            res.dyn("`ssh` without a literal remote command (an interactive or unknown remote shell)")
            return
        remote_cmd = " ".join(rest[k + 1:])
        if re.search(r"[$`]", remote_cmd) or depth >= 3:
            res.dyn("a remote command built from a variable or a substitution")
            return
        _script(remote_cmd, res, gate, depth + 1, remote=True)
        return
    if w in WRAPPERS:
        _note(res, w, remote)
        i = 0
        while i < len(rest) and (rest[i].startswith("-") or ASSIGN.match(rest[i]) or (w == "timeout" and re.fullmatch(r"[0-9.]+[smhd]?", rest[i]))):
            t = rest[i]
            if w == "env" and t in {"-S", "--split-string"} or t.startswith("-S"):
                res.dyn("`env -S` splits a string into a command")
            if ASSIGN.match(t) and DANGEROUS_ENV.match(ASSIGN.match(t).group(1)):
                res.dyn(f"sets {ASSIGN.match(t).group(1)}")
            i += 2 if t in WRAPPER_VALUE[w] and i + 1 < len(rest) else 1
        if rest[i:]:
            _command(rest[i:], res, gate, depth + 1, remote)
        return
    if "/" in w:
        _note(res, w, remote)                                                # judged by its full path against the list
        if not w.startswith("/"):
            res.dyn("runs a file by a relative path: it was not read")
        return
    _note(res, w, remote)


def _script(text, res, gate, depth, remote=False):
    code, bodies = _strip_heredocs(text)
    for body, quoted in bodies:
        if not quoted and re.search(r"[$`]\(|`", body):
            res.dyn("a command substitution inside an unquoted heredoc")
    try:
        stmts, _c, balanced = gate.scan(code)
    except Exception:
        res.dyn("the script could not be parsed")
        return
    if not balanced:
        res.dyn("the script could not be parsed (unbalanced quotes or brackets)")
        return
    for stmt in stmts:
        try:
            stages = gate.pipeline_stages(stmt)
        except Exception:
            res.dyn("the script could not be parsed")
            return
        for stage in stages:
            st = stage[0] if isinstance(stage, tuple) else stage
            for inner in gate.subst_bodies(st):                              # $( … ), <( … ), backticks: judged as commands
                if depth >= 3:
                    res.dyn("command substitutions nested too deeply")
                else:
                    _script(inner, res, gate, depth + 1, remote)
            _stage(st, res, gate, depth, remote)


def _stage(st, res, gate, depth, remote):
    s = st.strip()
    while True:                                                              # drop leading flow keywords: `then x`, `do x`, `if x`
        m = re.match(r"^(then|do|else|elif|if|while|until|!|\{|time)\b\s*(.*)$", s, re.S)
        if not m:
            break
        s = m.group(2)
    if not s or re.match(r"^(for|case|select|in|function|done|fi|esac|\}|\)|;;)\b", s) or FUNC_DEF.match(s):
        return
    s = _blank_substitutions(s)
    try:
        toks = shlex.split(s, posix=True)
    except ValueError:
        res.dyn("a command line this scan cannot tokenise")
        return
    clean, stdin_redirect, i = [], False, 0
    while i < len(toks):
        t = toks[i]
        m = re.match(r"^(\d*|&)(<<-?|<<<|<|>>|>\||>&|>)(.*)$", t)
        if m and not t.startswith("<(") and not t.startswith(">("):
            if m.group(2) in ("<", "<<<", "<<", "<<-") and not m.group(1).strip("&"):
                stdin_redirect = stdin_redirect or m.group(2) == "<"
            i += 1 if m.group(3) else 2                                      # `> file` or `>file`
            continue
        clean.append(t)
        i += 1
    if clean:
        _command(clean, res, gate, depth, remote, stdin_redirect)


def scan(text, gate, allowed_programs=()):
    """The verdict of the static checks: eligible (bool), dynamic (reasons), programs, outside (programs not on the list), own_path."""
    res = _Result()
    if not isinstance(text, str) or "\x00" in text or len(text.encode("utf-8", "replace")) > MAX_BYTES:
        return {"eligible": False, "dynamic": ["not text, or too large to review"], "programs": [], "remote_programs": [], "outside": [],
                "own_path": False}
    shebang = re.match(r"#!\s*(\S+)(?:\s+(\S+))?", text)
    if shebang:
        interp = (shebang.group(2) if shebang.group(1).endswith("/env") else shebang.group(1)) or ""
        if interp.rsplit("/", 1)[-1] not in {"sh", "bash", "dash", "zsh", "ksh", "ash"}:
            res.dyn("the script is not a shell script")
    own = bool(OWN_PATH.search(text))
    if own:
        res.dyn("the script reads its own path ($0), which would be the pipe it runs from")
    funcs = set(FUNC_DEF.findall(text))
    _script(text, res, gate, 0)
    allowed = {str(a) for a in (allowed_programs or [])}
    names = sorted(p for p in res.programs | res.remote if p not in funcs)
    outside = sorted(p for p in names if p not in allowed)           # a bare name or an absolute path, exactly as listed
    return {"eligible": not res.dynamic and not outside, "dynamic": res.dynamic, "programs": sorted(res.programs - funcs),
            "remote_programs": sorted(res.remote - funcs), "outside": outside, "own_path": own}
