"""Starts every server and checks each one with client.py. See .github/workflows/ci.yml."""

import json
import os
import pathlib
import secrets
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


UDP = {n: free_port(socket.SOCK_DGRAM) for n in ("rust", "fixed", "python", "node", "gw_py", "gw_node", "gw_cf", "gw_dev", "cf_udp", "cf_tight", "cf_dev")}
TCP = {n: free_port(socket.SOCK_STREAM) for n in ("python", "node", "cf", "ws", "cf_udp", "cf_tight", "cf_dev", "queue")}
IDLE = 2
# New keys for each run: the local Durable Objects keep their data on the disk.
DEVICES = json.dumps({name: secrets.token_hex(16) for name in ("door1", "lamp1", "door2", "lamp2", "push")})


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


def udp_worker(name, limits="", source="udp", *args):
    """Workers get UDP ports from the configuration only."""
    folder = TS / ".wrangler"
    folder.mkdir(exist_ok=True)
    text = (TS / f"wrangler.{source}.toml").read_text()
    text = text.replace(f'"worker-{source}.mjs"', f'"../worker-{source}.mjs"').replace("port = 5683", f"port = {UDP[name]}\n{limits}")
    config = folder / f"{name}.toml"
    config.write_text(text)
    return wrangler(name, "-c", str(config), *args)


SERVERS = [
    ([ROOT / "target/debug/examples/udp_server", f"127.0.0.1:{UDP['rust']}"], ROOT, {}),
    ([ROOT / "target/debug/examples/fixed_server", f"127.0.0.1:{UDP['fixed']}"], ROOT, {}),
    ([sys.executable, "main.py", str(UDP["python"])], PY, {}),
    (["node", "udp.mjs", str(UDP["node"])], TS, {}),
    ([sys.executable, "-m", "uvicorn", "main:app", "--log-level", "warning", "--port", str(TCP["python"])], PY, TOKEN),
    (["node", "server.mjs"], TS, {**TOKEN, "PORT": str(TCP["node"])}),
    wrangler("cf", "--var", "COAP_TOKEN:interop"),
    wrangler("ws", "../../tests/interop/open_worker.mjs"),
    udp_worker("cf_udp"),
    udp_worker("cf_tight", f"idle_timeout_ms = {IDLE * 1000}\nmax_pending_bytes = 8192\n"),
    udp_worker("cf_dev", f"idle_timeout_ms = {IDLE * 1000}\n", "devices", "--var", f"DEVICES:{DEVICES}", "--var", "COAP_TOKEN:interop"),
    wrangler("queue", "-c", "../../tests/interop/wrangler.queue.toml"),
    gateway("gw_py", "python"),
    gateway("gw_node", "node"),
    gateway("gw_cf", "cf"),
    gateway("gw_dev", "cf_dev"),
]
CHECKS = {
    "Rust, UDP": f"coap://127.0.0.1:{UDP['rust']}",
    "Rust without a heap, UDP": f"coap://127.0.0.1:{UDP['fixed']}",
    "Python, UDP": f"coap://127.0.0.1:{UDP['python']}",
    "TypeScript, UDP": f"coap://127.0.0.1:{UDP['node']}",
    "gateway to Python ASGI": f"coap://127.0.0.1:{UDP['gw_py']}",
    "gateway to Node HTTP": f"coap://127.0.0.1:{UDP['gw_node']}",
    "gateway to Workers runtime": f"coap://127.0.0.1:{UDP['gw_cf']}",
    "Workers runtime, UDP": f"coap://127.0.0.1:{UDP['cf_udp']}",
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
        folder = ROOT / "tests/interop"
        commands = {name: [folder / "client.py", uri] for name, uri in CHECKS.items()}
        commands["Workers runtime, UDP with small limits"] = [folder / "worker_udp.py", str(UDP["cf_tight"]), str(IDLE)]
        commands = {name: [sys.executable, *command] for name, command in commands.items()}
        # Each check has its own devices, because the server refuses numbers that it saw before.
        for name, port, n in (("Workers runtime", "cf_dev", "1"), ("gateway to Workers runtime", "gw_dev", "2")):
            keys = json.dumps({k: v for k, v in json.loads(DEVICES).items() if k.endswith(n)})
            commands[f"{name}, one object for each device"] = ["node", folder / "worker_devices.mjs", str(UDP[port]), keys]
        push = [str(TCP["cf_dev"]), "push", json.loads(DEVICES)["push"], "interop"]
        commands["Workers runtime, push over a WebSocket"] = ["node", folder / "worker_sockets.mjs", *push]
        commands["Workers runtime, a queue joins measurements"] = ["node", folder / "queue.mjs", str(TCP["queue"])]
        checks = {
            name: subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for name, command in commands.items()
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
