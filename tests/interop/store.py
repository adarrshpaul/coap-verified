"""`SecureApp` of the TypeScript and Python packages with libcoap: large bodies in both directions.

Needs OURS=typescript or OURS=python, see programs.py, and coap-client (libcoap with OSCORE).
"""

import pathlib
import shutil
import socket
import subprocess
import tempfile

from programs import ours, wait_for

SECRET = "0102030405060708090a0b0c0d0e0f10"
tool = next(filter(None, (shutil.which(f"coap-client{end}") for end in ("-openssl", "-gnutls", ""))), None)
assert tool, "coap-client is missing"
tmp = pathlib.Path(tempfile.mkdtemp())
(tmp / "conf").write_text(f'master_secret,hex,"{SECRET}"\nsender_id,ascii,"c"\nrecipient_id,hex,"53"\n')
with socket.socket(type=socket.SOCK_DGRAM) as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
server = subprocess.Popen([*ours("secure"), f"127.0.0.1:{port}"], stdout=subprocess.DEVNULL)
try:
    wait_for(port, server)
    runs = 0
    for up in (10, 1100, 3000):
        for down in (10, 600, 1100, 3000, 7900):
            (tmp / "body").write_bytes(b"u" * up)
            out = tmp / f"{up}-{down}"
            command = [tool, "-B", "10", "-E", f"{tmp / 'conf'},{tmp / 'seq'}", "-m", "post", "-f", tmp / "body"]
            p = subprocess.run([*command, "-o", out, f"coap://127.0.0.1:{port}/{up}/{down}"], capture_output=True, timeout=30)
            # The answer repeats one letter: how often a command ran before.
            want = bytes([ord("a") + runs]) * down
            got = out.read_bytes() if out.exists() else p.stderr
            ok = got == want
            print("PASS" if ok else "FAIL", f"libcoap, {up} bytes up, {down} bytes down, one run", "" if ok else got[:200])
            if not ok:
                raise SystemExit(1)
            runs += 1
    print(f"{runs} checks passed")
finally:
    server.terminate()
    server.wait()
