#!/usr/bin/python3 -I
"""keeper-run: run a shell script from the bytes the keeper reviewed (docs/design-tiered-approval.md, section 5).

    /opt/agent-guardrails/bin/keeper-run <sh|bash> <script> [args...] [< input]

1. It reads the script file ONCE, and its own standard input to the end (only when `< file` made it a regular file), into memory.
2. It sends those bytes, the arguments and the working directory to the daemon (`run-check`) and waits for the verdict. The daemon applies the
   plan, the static scan and, for an automatically approved plan, one reviewer; it records the verdict bound to the sha256 of the content.
3. On `allow` it checks that the sha256 the daemon judged is the sha256 of the bytes it holds, then executes THOSE bytes: the script from a
   sealed in-memory file (Linux) or a pipe (elsewhere), the input as the child's standard input. Nothing is read from the file again, so a
   change to the file after the check changes nothing.

What it does not do: it runs as the agent's own user (a human-approved plan still allows any script), it does not freeze files the script
reads as data, and the programs the script calls are bounded by name only. `$0` is the in-memory path, so a script that reads its own path
is refused by the scan. Standard library only. Python 3.9+. Exit codes: the script's own; 77 refused by the keeper; 126 not run (a problem
before or around the check).
"""
import base64, fcntl, hashlib, json, os, socket, stat, subprocess, sys, threading

SOCKETS = ("/opt/agent-guardrails/run/keeper.sock", "/run/keeper/keeper.sock")
SOCKET = os.environ.get("KEEPER_SOCKET_FOR_TESTS") if os.environ.get("KEEPER_TEST_MODE") == "1" else None
SOCKET = SOCKET or next((p for p in SOCKETS if os.path.exists(p)), SOCKETS[0])
INTERPRETERS = {"sh": ("/bin/sh", "/usr/bin/sh"), "bash": ("/bin/bash", "/usr/bin/bash")}      # absolute paths: never looked up in PATH
SCRIPT_MAX, STDIN_MAX = 200 * 1024, 300 * 1024
ASK_TIMEOUT = 180                                                  # a reviewer's answer can take a while
F_ADD_SEALS, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, F_SEAL_WRITE = 1033, 1, 2, 4, 8


def forbidden_env(env):
    """Variable names that change what a program is or how a shell starts."""
    names = {"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "IFS", "CDPATH", "PROMPT_COMMAND"}
    return sorted(k for k in env if k in names or k.startswith(("LD_", "DYLD_", "PYTHON", "BASH_FUNC_")))


def ask(req, path=None, timeout=ASK_TIMEOUT):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path or SOCKET)
        s.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf)
    finally:
        s.close()


def read_script(path):
    """The script's bytes, read once, from a regular file."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(fd)
        if not os.path.isfile(path) or st.st_size > SCRIPT_MAX:
            raise ValueError("the script is not a regular file, or is larger than %d bytes" % SCRIPT_MAX)
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
            if len(data) > SCRIPT_MAX:
                raise ValueError("the script is larger than %d bytes" % SCRIPT_MAX)
        return data
    finally:
        os.close(fd)


def read_stdin(fd=0):
    """The input the wrapper was given with `< file`: read once, to the end, ONLY when standard input is a regular file. A terminal, a pipe
    that never closes, a socket or /dev/null gives no input (and the child gets /dev/null): a wrapper that waited on an inherited pipe would
    hang the agent's tool call, and the hook only accepts the `< file` shape anyway."""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return b""
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                return data
            data += chunk
            if len(data) > STDIN_MAX:
                raise ValueError("the input is larger than %d bytes" % STDIN_MAX)
    except OSError:
        return b""


def sealed_fd(data, name):
    """A read-only in-memory file nobody can change any more (Linux memfd with seals), or None where that does not exist."""
    if not hasattr(os, "memfd_create"):
        return None
    try:
        fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    except OSError:
        return None
    try:
        view, off = memoryview(data), 0
        while off < len(data):
            off += os.write(fd, view[off:])
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)
        return fd
    except OSError:
        os.close(fd)
        return None


def _feed(wfd, data):
    try:
        with os.fdopen(wfd, "wb") as w:
            w.write(data)
    except OSError:
        pass


def execute(interp, script, args, stdin_data, env=None):
    """Run `script` (bytes) with `interp` ('sh' or 'bash'), `args`, and `stdin_data` as the child's standard input. Returns the exit code."""
    path = next((p for p in INTERPRETERS[interp] if os.path.exists(p)), None)
    if path is None:
        raise OSError("no %s at its usual absolute path" % interp)
    keep, writers = [], []
    sfd = sealed_fd(script, "keeper-script")
    if sfd is None:
        r, w = os.pipe()
        sfd = r
        writers.append((w, script))
    keep.append(sfd)
    ifd = sealed_fd(stdin_data, "keeper-input") if stdin_data else None
    if stdin_data and ifd is None:
        r, w = os.pipe()
        ifd = r
        writers.append((w, stdin_data))
    threads = [threading.Thread(target=_feed, args=(w, d), daemon=True) for w, d in writers]
    for t in threads:
        t.start()
    try:
        proc = subprocess.Popen([path, "/dev/fd/%d" % sfd] + list(args), stdin=ifd if ifd is not None else subprocess.DEVNULL,
                                pass_fds=tuple(keep), env=env if env is not None else dict(os.environ), close_fds=True)
    finally:
        for fd in keep + ([ifd] if ifd is not None else []):
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        return proc.wait()


def run(argv, ask_fn=ask, env=None, cwd=None, out=sys.stderr):
    """The whole wrapper, testable: returns the exit code."""
    env = dict(os.environ) if env is None else env
    if len(argv) < 2 or argv[0] not in INTERPRETERS or argv[1].startswith("-"):
        print("usage: keeper-run <sh|bash> <script> [args...] [< input]", file=out)
        return 126
    bad = forbidden_env(env)
    if bad:
        print("keeper-run: refusing to run with %s set in the environment" % ", ".join(bad), file=out)
        return 126
    interp, name, args = argv[0], argv[1], argv[2:]
    try:
        script = read_script(name)
        stdin_data = read_stdin()
        script.decode("utf-8")                                                       # the daemon reads text only
        stdin_data.decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as e:
        print("keeper-run: cannot read the script or its input (%s)" % type(e).__name__, file=out)
        return 126
    req = {"op": "run-check", "cwd": cwd or os.getcwd(), "interpreter": interp, "script": name, "args": args,
           "script_b64": base64.b64encode(script).decode(), "stdin_b64": base64.b64encode(stdin_data).decode()}
    try:
        resp = ask_fn(req)
    except (OSError, ValueError) as e:
        print("keeper-run: the keeper is not reachable (%s); nothing was run" % type(e).__name__, file=out)
        return 126
    if resp.get("decision") != "allow":
        print(resp.get("reason") or "keeper: refused", file=out)
        return 77
    if resp.get("sha256") != hashlib.sha256(script).hexdigest():
        print("keeper-run: the keeper judged other bytes than the ones read; nothing was run", file=out)
        return 126
    try:
        return execute(interp, script, args, stdin_data, env)
    except OSError as e:
        print("keeper-run: could not start the script (%s)" % type(e).__name__, file=out)
        return 126


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
