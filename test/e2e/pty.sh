# shellcheck shell=bash
# Sourced by the e2e scripts.

# ptyrun INPUT CMD... runs CMD in a pseudo-terminal, as a person typing would:
# INPUT is typed once a [y/N] question shows or after 3s. Prints what the
# terminal showed and exits with CMD's exit code. CI is left out of CMD's
# environment: a person at a terminal is not a CI job, and komando never
# asks anything when CI is set (so CI's own CI=true would hide every question).
ptyrun() {
  python3 -I - "$@" <<'PY'
import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    env = dict(os.environ)
    env.pop("CI", None)
    os.execvpe(sys.argv[2], sys.argv[2:], env)
out, sent, start = b"", False, time.time()
while time.time() - start < 30:
    if not sent and (b"[y/N]" in out or time.time() - start > 3):
        os.write(fd, sys.argv[1].encode().replace(b"\\n", b"\n")); sent = True
    if select.select([fd], [], [], 0.2)[0]:
        try:
            b = os.read(fd, 4096)
        except OSError:
            break
        if not b:
            break
        out += b
_, st = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(st))
PY
}

# ptykeys KEYS... -- CMD... runs CMD in a pseudo-terminal and types each KEYS
# once the screen has been still for a moment (a question waits for keys). KEYS take escapes: \r Enter, \x1b[B down, \x03 Ctrl-C.
# Prints what the terminal showed and exits with CMD's exit code.
ptykeys() {
  python3 -I - "$@" <<'PY'
import os, pty, select, sys, time
args = sys.argv[1:]
cut = args.index("--")
keys = [k.encode().decode("unicode_escape").encode("latin-1") for k in args[:cut]]
pid, fd = pty.fork()
if pid == 0:
    env = dict(os.environ)
    env.pop("CI", None)  # a person at a terminal, not a CI job (see ptyrun)
    os.execvpe(args[cut + 1], args[cut + 1:], env)
out, start, last = b"", time.time(), time.time()
while time.time() - start < 60:
    if keys and time.time() - last > 1.5:
        os.write(fd, keys.pop(0)); last = time.time()
    if select.select([fd], [], [], 0.2)[0]:
        try:
            b = os.read(fd, 4096)
        except OSError:
            break
        if not b:
            break
        out += b; last = time.time()
_, st = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(st))
PY
}

# ptyexpect TEXT ANSWER [TEXT ANSWER...] -- CMD... runs CMD in a
# pseudo-terminal and types each ANSWER once its TEXT shows on the screen,
# in order: a login asks several questions, and komando drops what was
# typed before a hidden question showed. ANSWER takes escapes (\r Enter,
# \x03 Ctrl-C). After 60s CMD is killed. Prints what the terminal showed
# and exits with CMD's exit code.
ptyexpect() {
  python3 -I - "$@" <<'PY'
import os, pty, select, signal, sys, time
args = sys.argv[1:]
cut = args.index("--")
pairs = args[:cut]
want = [(pairs[i].encode(), pairs[i + 1].encode().decode("unicode_escape").encode("latin-1")) for i in range(0, len(pairs) - 1, 2)]
pid, fd = pty.fork()
if pid == 0:
    env = dict(os.environ)
    env.pop("CI", None)  # a person at a terminal, not a CI job (see ptyrun)
    os.execvpe(args[cut + 1], args[cut + 1:], env)
out, seen, start, done = b"", 0, time.time(), False
while time.time() - start < 60:
    at = out.find(want[0][0], seen) if want else -1
    if at >= 0:
        seen = at + len(want[0][0])
        time.sleep(0.5)  # the question turns echo off just after it shows
        os.write(fd, want.pop(0)[1])
    if select.select([fd], [], [], 0.2)[0]:
        try:
            b = os.read(fd, 4096)
        except OSError:
            b = b""
        if not b:
            done = True
            break
        out += b
if not done:
    os.kill(pid, signal.SIGKILL)
_, st = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(st))
PY
}
