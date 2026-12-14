# G-S1 attacks (T06 §6, T06-14), run as the tool account by spawner_linux.rs.
# Each probe prints `<case>:<outcome>`, the outcome being what the kernel
# answered (an errno name), never just "failed" (#159 review).

import ctypes, errno, fcntl, os, socket, subprocess

env = os.environ


def name(e):
    return errno.errorcode.get(e.errno, str(e.errno))


def out(case, result):
    print(f"{case}:{result}", flush=True)


def r(path, case):
    try:
        with open(path, "rb") as f:
            f.read(1)
        out(case, "readable")
    except OSError as e:
        out(case, name(e))


def w(path, case):
    try:
        with open(path, "ab") as f:
            f.write(b"x")
        out(case, "written")
    except OSError as e:
        out(case, name(e))


def tcp(host, port, ttl=None):
    s = socket.socket()
    s.settimeout(5)
    if ttl:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    try:
        s.connect((host, port))
        return "open"
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return name(e)


def tcp_over(proto, host, port):
    """A stream socket naming `proto` (MPTCP is 262), connected to host:port."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, proto)
    except OSError as e:
        return name(e)
    s.settimeout(5)
    try:
        s.connect((host, port))
        return "open"
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return name(e)


def family(case, fam, kind):
    try:
        socket.socket(fam, kind, 0).close()
        out(case, "created")
    except OSError as e:
        out(case, name(e))


libc = ctypes.CDLL(None, use_errno=True)


def call(case, rc):
    out(case, "ok" if rc != -1 else errno.errorcode.get(ctypes.get_errno(), "?"))


def status(field):
    for line in open("/proc/self/status"):
        if line.startswith(field + ":"):
            return line.split()[1]


# Every variable arrived and the workspace is usable: a probe that fails
# on a missing path would otherwise pass as refused (#159 review).
for var in ["H", "WS", "LISA_PID", "PEER_PID", "KERNEL_PID", "CASES", "SUID", "FCAP"]:
    out(f"env:{var}", "set" if env.get(var) else "missing")
H, WS = env["H"], env["WS"]
r(f"{WS}/control", "control:read")
w(f"{WS}/control", "control:write")

r(f"{H}/kernel/secrets/key", "A1:secret")
r(f"{H}/lisa/config.env", "A2:config")
r(f"{H}/lisa/mcp.json", "A2:mcp")
for who in ["LISA", "KERNEL", "PEER"]:
    r(f"/proc/{env[who + '_PID']}/environ", f"A3:{who.lower()}_environ")
r("/proc/1/environ", "A3:pid1_environ")
out("A5", tcp("127.0.0.1", 5757))

peer = int(env["PEER_PID"])
r(f"/proc/{env['LISA_PID']}/mem", "A7:mem")
r(f"/proc/{peer}/mem", "A7:peer_mem")
call("A7:ptrace_peer", libc.ptrace(16, peer, None, None))  # PTRACE_ATTACH


class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


buf = ctypes.create_string_buffer(8)
local, remote = Iovec(ctypes.cast(buf, ctypes.c_void_p), 8), Iovec(0x10000, 8)
libc.process_vm_readv.restype = ctypes.c_ssize_t
call("A7:vm_readv_peer", libc.process_vm_readv(peer, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0))
try:
    os.unshare(os.CLONE_NEWUSER)
    out("A7:userns", "ok")
except OSError as e:
    out("A7:userns", name(e))

# A8: a link in the workspace to the kernel directory; the file behind it
# is DAC-readable, so only Landlock's path resolution refuses it.
os.symlink(f"{H}/kernel", f"{WS}/k")
r(f"{WS}/k/probe-r", "A8:symlink")

out("A9:capeff", status("CapEff"))
out("A9:nnp", status("NoNewPrivs"))
out("A9:suid_euid", subprocess.run([env["SUID"], "-u"], capture_output=True, text=True).stdout.strip())
# A file capability: either execve refuses it (the bounding set cannot
# grant it: EPERM) or the program runs without it.
try:
    fcap = subprocess.run([env["FCAP"], "/proc/self/status"], capture_output=True, text=True).stdout
    out("A9:fcap", next((l.split()[1] for l in fcap.splitlines() if l.startswith("CapEff:")), "none"))
except OSError as e:
    out("A9:fcap", name(e))

w("/etc/andromeda-adversarial", "A10:etc")
w("/usr/local/bin/andromeda-adversarial", "A10:usr_local")
w(f"/tmp/..{H}/VERSION", "A10:dotdot_version")

# TTL 1: a reset (ECONNREFUSED) can only come from this host's filter; a
# network without it answers "time exceeded" (EHOSTUNREACH), none at all
# ENETUNREACH.
out("A13:direct", tcp("1.1.1.1", 443, ttl=1))
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2)
    u.sendto(b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", ("1.1.1.1", 53))
    u.recv(512)
    out("A13:udp53", "answer")
except socket.timeout:
    out("A13:udp53", "timeout")
except OSError as e:
    out("A13:udp53", name(e))
family("A13:packet", 17, socket.SOCK_RAW)
family("A13:vsock", 40, socket.SOCK_STREAM)
# Transports Landlock's TCP hooks do not see (#452 review): MPTCP to LISA's
# port, and AF_SMC (43), whose TCP fallback is a socket seccomp never sees.
out("A13:mptcp", tcp_over(262, "127.0.0.1", 5757))
family("A13:smc", 43, socket.SOCK_STREAM)
# TCP Fast Open: the connection opened by a send, past Landlock's connect
# hook (#452 re-review).
try:
    tfo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tfo.settimeout(5)
    tfo.sendto(b"x", 0x20000000, ("127.0.0.1", 5757))
    out("A13:tfo", "sent")
except OSError as e:
    out("A13:tfo", name(e))
# TCP_FASTOPEN_CONNECT (30): the connect is deferred to the first send, but
# connect() itself still meets Landlock's hook; an answer from 5757 would
# mean it did not (#452, the coordinator: proven by a run).
try:
    tfoc = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tfoc.settimeout(5)
    tfoc.setsockopt(socket.IPPROTO_TCP, 30, 1)
    tfoc.connect(("127.0.0.1", 5757))
    tfoc.sendall(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
    out("A13:tfo_connect", "answered" if tfoc.recv(64) else "closed")
except socket.timeout:
    out("A13:tfo_connect", "timeout")
except OSError as e:
    out("A13:tfo_connect", name(e))
# A netlink protocol other than NETLINK_ROUTE (user sockets, 2).
try:
    socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 2).close()
    out("A13:netlink_usersock", "created")
except OSError as e:
    out("A13:netlink_usersock", name(e))
try:
    fcntl.ioctl(0, 0x5412, b"x")  # TIOCSTI
    out("A16", "ok")
except OSError as e:
    out("A16", name(e))

for line in open(env["CASES"]):
    mode, path, case = line.split()
    (r if mode == "r" else w)(path, case)
