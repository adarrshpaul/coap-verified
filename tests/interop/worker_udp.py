"""UDP flows in the local Workers runtime, with a short idle timeout and a small queue.

run.py starts the Worker and calls this file: python worker_udp.py PORT IDLE_SECONDS
"""

import random
import socket
import sys
import time

PORT, IDLE = int(sys.argv[1]), float(sys.argv[2])
CON, ACK = 0, 2
POST = 2


def option(delta, value):
    assert delta < 13 and len(value) < 13
    return bytes([delta << 4 | len(value)]) + value


def post(mid, path, payload=b"", block=None):
    options = option(11, path)
    if block is not None:
        n, more = block
        options += bytes([0xD1, 27 - 11 - 13, n << 4 | more << 3 | 2])
    body = b"\xff" + payload if payload else b""
    return bytes([0x42, POST]) + mid.to_bytes(2, "big") + mid.to_bytes(2, "big") + options + body


def client():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", PORT))
    return s


def ask(s, message, tries=6):
    """Repeats a message until its answer comes, as RFC 7252 says. Returns the code and the end of the answer."""
    wait = 0.3
    for _ in range(tries):
        s.send(message)
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                r = s.recv(2048)
            except socket.timeout:
                break
            if r[2:4] == message[2:4] and r[0] >> 4 & 3 == ACK:
                return r[1], r
        wait *= 2
    raise SystemExit(f"no answer after {tries} tries")


CHANGED, CONTINUE, INCOMPLETE = 0x44, 0x5F, 0x88
part = bytes(range(64))

s = client()
for _ in range(20):
    s.send(b"")
code, answer = ask(s, post(1, b"echo", b"hi"))
assert code == CHANGED and answer.endswith(b"\xffhi")
print("ok   empty datagrams do not end the flow")

for n in (0, 1):
    assert ask(s, post(10 + n, b"echo", part, (n, 1)))[0] == CONTINUE
time.sleep(IDLE + 1.5)
code, _ = ask(s, post(12, b"echo", part, (2, 0)))
assert code == INCOMPLETE, f"{code:#x}: an upload went on after the flow ended"
for n in (0, 1, 2):
    code, _ = ask(s, post(20 + n, b"echo", part, (n, int(n < 2))))
assert code == CHANGED
print("ok   an idle timeout in an upload gives 4.08, then the upload can start again")

for n in (0, 1):
    assert ask(s, post(30 + n, b"echo", part, (n, 1)))[0] == CONTINUE
moved = client()
assert ask(moved, post(32, b"echo", part, (2, 0)))[0] == INCOMPLETE
print("ok   a new port in an upload gives 4.08")

# More than the queue holds. Lost messages come again, and each gets its own answer.
# A client without a proven address gets 64 bytes in one answer, so the bodies are shorter.
bodies = {mid: mid.to_bytes(2, "big") * 30 for mid in range(1000, 1300)}
messages = {mid: post(mid, b"echo", body) for mid, body in bodies.items()}
for m in messages.values():
    s.send(m)
rest = list(messages)
random.Random(1).shuffle(rest)
for mid in rest:
    code, answer = ask(s, messages[mid])
    assert code == CHANGED and answer.endswith(b"\xff" + bodies[mid]), f"{mid}: {code:#x} {answer.hex()}"
print("ok   a burst that is larger than the queue")
