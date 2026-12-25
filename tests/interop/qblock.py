"""Q-Block1 and Q-Block2 (RFC 9177) with libcoap in both directions, also with lost packets.

Needs coap-client and coap-server from a libcoap with Q-Block, and `cargo build --examples`.
"""

import contextlib
import pathlib
import random
import shutil
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

BIN = pathlib.Path(__file__).resolve().parents[2] / "target/debug/examples/qblock"
DATA = random.Random(1).randbytes(40_000)
checks = 0


def tool(name):
    """Debian and Ubuntu add the name of the TLS library to the program name."""
    for full in (name, f"{name}-openssl", f"{name}-gnutls"):
        path = shutil.which(full) or shutil.which(full, path="/opt/homebrew/opt/libcoap/bin")
        if path:
            return path
    raise SystemExit(f"{name} is missing")


def port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check(name, ok, detail=""):
    global checks
    print("PASS" if ok else "FAIL", name, "" if ok else detail, flush=True)
    if not ok:
        raise AssertionError(name)
    checks += 1


def run(*cmd):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, timeout=120)
    return p.stdout, p.stderr.decode(errors="replace")


# 5 = COAP_BLOCK_USE_LIBCOAP + COAP_BLOCK_TRY_Q_BLOCK
FLAGS = ("-N", "-L5", "-B25", "-v7")


def answers(number, server):
    """Pings until the server answers. On a busy computer, a server can need more than a second to start."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("127.0.0.1", number))
        s.settimeout(0.1)
        for i in range(100):
            if server.poll() is not None:
                return False
            try:
                s.send(bytes([0x40, 0, 0x70, i]))
                if s.recv(100)[0] >> 4 == 7:
                    return True
            except socket.timeout:
                pass
            except ConnectionRefusedError:
                time.sleep(0.1)
    return False


@contextlib.contextmanager
def running(command):
    """Another transfer can take a free port before the server has it. Then use a new one."""
    for _ in range(3):
        number = port()
        with tempfile.TemporaryFile() as log:
            server = subprocess.Popen(command(number), stdout=subprocess.DEVNULL, stderr=log)
            try:
                if answers(number, server):
                    yield number
                    return
            finally:
                server.terminate()
                server.wait()
            log.seek(0)
            print(f"no answer on port {number}, exit code {server.returncode}:", log.read()[-1000:], flush=True)
    raise AssertionError("the server did not start")


def libcoap_client(tmp, loss):
    with running(lambda number: [BIN, "serve", f"127.0.0.1:{number}"]) as number:
        here = f"127.0.0.1:{number}"
        url, back = f"coap://{here}/file", tmp / f"back{loss}"
        begin = time.monotonic()
        # Four of the 40 blocks, in different sets. With random losses, about 1 upload in 20 stops:
        # if the same block is lost two times, libcoap ends the upload after 4 seconds, a moment
        # before our server asks again. RFC 9177 section 7.2 says to ask after 4 seconds.
        lost = ("-l", "6,17,18,33") if loss else ()
        out, err = run(tool("coap-client"), *FLAGS, *lost, "-mput", "-f", tmp / "data", url)
        seconds = time.monotonic() - begin
        log = out.decode(errors="replace") + err
        # Without this line libcoap uses Block1, and the test would show nothing.
        check(f"libcoap client, loss {loss}%: uses Q-Block", "Q-Block support available" in log, log[:3000])
        mine, err = run(BIN, "get", here, "file")
        check(f"libcoap client, loss {loss}%: upload, {seconds:.1f} s", mine == DATA, err)
        # libcoap does not put the option into a GET by itself, but section 4.1 needs it there.
        # 0x0e is block 0, more, 1024 bytes. Packets 1 and 2 are the probe and the GET: libcoap
        # does not send a lost NON GET again. So lose exact later packets, not random ones.
        lost = ("-l", "3,5") if loss else ()
        out, err = run(tool("coap-client"), *FLAGS, *lost, "-O", "31,0x0e", "-o", back, url)
        log = out.decode(errors="replace") + err
        check(f"libcoap client, loss {loss}%: Q-Block2 in the answer", "Q-Block2:39/_/1024" in log, log[-2000:])
        check(f"libcoap client, loss {loss}%: download", back.exists() and back.read_bytes() == DATA)


def libcoap_server(tmp, loss):
    def command(number):
        return [tool("coap-server"), "-A", "127.0.0.1", "-p", str(number), "-L5", "-d10", "-l", f"{loss}%"]

    with running(command) as number:
        there = f"127.0.0.1:{number}"
        _, err = run(BIN, "put", there, "example_data", tmp / "data")
        check(f"libcoap server, loss {loss}%: upload, {err.strip()}", "2.0" in err, err)
        mine, err = run(BIN, "get", there, "example_data")
        check(f"libcoap server, loss {loss}%: download, {err.strip()}", mine == DATA, err)


with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor() as pool:
    tmp = pathlib.Path(tmp)
    (tmp / "data").write_bytes(DATA)
    # Each pair has its own port, so they can run at the same time.
    jobs = [pool.submit(f, tmp, loss) for f in (libcoap_client, libcoap_server) for loss in (0, 10)]
    errors = [e for e in (job.exception() for job in jobs) if e]

if errors:
    raise errors[0]
print(f"{checks} checks passed")
