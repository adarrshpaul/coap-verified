"""Starts every server and checks each one with client.py. See .github/workflows/ci.yml."""

import os
import pathlib
import socket
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
TS, PY = ROOT / "examples/typescript", ROOT / "examples/python"
TOKEN = {"COAP_TOKEN": "interop"}


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


UDP = {n: free_port(socket.SOCK_DGRAM) for n in ("rust", "fixed", "python", "node", "gw_py", "gw_node", "gw_cf")}
TCP = {n: free_port(socket.SOCK_STREAM) for n in ("python", "node", "cf", "ws")}


def gateway(udp, tcp):
    env = {
        **TOKEN,
        "COAP_TARGET": f"http://127.0.0.1:{TCP[tcp]}/",
        "COAP_LISTEN": f"127.0.0.1:{UDP[udp]}",
        "COAP_ADMIN_LISTEN": "127.0.0.1:0",
    }
    return [ROOT / "target/debug/coap-gateway"], ROOT, env


def wrangler(tcp, *args):
    port = str(TCP[tcp])
    cmd = ["npx", "--yes", "wrangler@4", "dev", "--ip", "127.0.0.1", "--port", port, "--inspector-port", "0"]
    return [*cmd, *args], TS, {"WRANGLER_SEND_METRICS": "false", "CI": "1"}


SERVERS = [
    ([ROOT / "target/debug/examples/udp_server", f"127.0.0.1:{UDP['rust']}"], ROOT, {}),
    ([ROOT / "target/debug/examples/fixed_server", f"127.0.0.1:{UDP['fixed']}"], ROOT, {}),
    ([sys.executable, "main.py", str(UDP["python"])], PY, {}),
    (["node", "udp.mjs", str(UDP["node"])], TS, {}),
    ([sys.executable, "-m", "uvicorn", "main:app", "--log-level", "warning", "--port", str(TCP["python"])], PY, TOKEN),
    (["node", "server.mjs"], TS, {**TOKEN, "PORT": str(TCP["node"])}),
    wrangler("cf", "--var", "COAP_TOKEN:interop"),
    wrangler("ws", "../../tests/interop/open_worker.mjs"),
    gateway("gw_py", "python"),
    gateway("gw_node", "node"),
    gateway("gw_cf", "cf"),
]
CHECKS = {
    "Rust, UDP": f"coap://127.0.0.1:{UDP['rust']}",
    "Rust without a heap, UDP": f"coap://127.0.0.1:{UDP['fixed']}",
    "Python, UDP": f"coap://127.0.0.1:{UDP['python']}",
    "TypeScript, UDP": f"coap://127.0.0.1:{UDP['node']}",
    "gateway to Python ASGI": f"coap://127.0.0.1:{UDP['gw_py']}",
    "gateway to Node HTTP": f"coap://127.0.0.1:{UDP['gw_node']}",
    "gateway to Workers runtime": f"coap://127.0.0.1:{UDP['gw_cf']}",
    "Workers runtime, WebSocket": f"coap+ws://127.0.0.1:{TCP['ws']}",
}


def wait_for_tcp(port):
    for _ in range(600):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise SystemExit(f"nothing listens on TCP port {port}")


def main():
    running, failed = [], 0
    try:
        for cmd, cwd, env in SERVERS:
            running.append(subprocess.Popen(cmd, cwd=cwd, env={**os.environ, **env}, stdout=subprocess.DEVNULL))
        for port in TCP.values():
            wait_for_tcp(port)
        time.sleep(1)
        client = ROOT / "tests/interop/client.py"
        checks = {
            name: subprocess.Popen([sys.executable, client, uri], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for name, uri in CHECKS.items()
        }
        for name, process in checks.items():
            output = process.communicate(timeout=120)[0]
            failed += process.returncode != 0
            print(f"== {name}: {'FAILED' if process.returncode else 'passed'}\n{output}")
    finally:
        for process in running:
            process.terminate()
        for process in running:
            process.wait(10)
    sys.exit(1 if failed else 0)


main()
