#!/usr/bin/env python3
"""Run `docker exec -it andromeda-demo andromeda …` on a pty and answer its prompts like a person would:
`[y/N]` with y, `Type CODE to …:` with the code shown."""
import fcntl, os, pty, re, select, struct, sys, termios, time
args = sys.argv[1:]
answer = True
if args and args[0] == "--no-answer": answer = False; args = args[1:]
env = dict(os.environ, DOCKER_HOST="unix://%s/.colima/default/docker.sock" % os.environ["HOME"], TERM="xterm-256color")
pid, fd = pty.fork()
if pid == 0:
    os.execvpe("docker", ["docker", "exec", "-it", "-e", "TERM=xterm-256color", "andromeda-demo", "andromeda"] + args, env)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 140, 0, 0))
buf = b""; answered = 0; t0 = time.time(); last = time.time()
while time.time() - t0 < float(os.environ.get("TTY_TIMEOUT", "12")):
    r, _, _ = select.select([fd], [], [], 0.3)
    if fd in r:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        buf += d; last = time.time()
    tail = buf[answered:].decode("utf-8", "replace")
    if answer and time.time() - last > 0.8:
        m = re.search(r"Type ([A-Z0-9]{4,8}) to [^\n]*:\s*$", tail)
        if m: os.write(fd, (m.group(1) + "\r").encode()); answered = len(buf); continue
        if re.search(r"\[y/N\]\s*$", tail): os.write(fd, b"y\r"); answered = len(buf); continue
sys.stdout.write(buf.decode("utf-8", "replace"))
