#!/usr/bin/env python3
"""Run ARGUS locally for debugging with isolated synthetic data.

Usage:
    python3 tools/debug_harness.py                 # non-demo: writes/config/auth/MCP testable
    python3 tools/debug_harness.py --demo          # demo mode: rejects all writes
    python3 tools/debug_harness.py --port 8199 --keep

The harness creates a temporary DATA directory from tools/build_demo_data.py,
neutralizes the router/DNS targets so nothing can reach a real router or
AdGuard, and starts app.py with ARGUS_DEBUG=1 on localhost. The temp directory
is removed on exit unless --keep is passed.
"""
import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def make_debug_data(data_dir: Path, demo: bool):
    """Build a synthetic snapshot and make every outbound target harmless."""
    subprocess.run([sys.executable, str(ROOT / "tools" / "build_demo_data.py"),
                    "--out", str(data_dir)], check=True, cwd=str(ROOT))
    config_path = data_dir / "config.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        config = {}
    config.update({
        "router_host": "127.0.0.1",
        "ssh_port": 22,
        "ssh_user": "debug",
        "ssh_key": "/nonexistent/argus-debug-key",
        "pull_interval": 86400,
        "lists_interval": 86400,
        "auto_cleanup": False,
        "connection_mode": "pull",
        "shodan_enabled": False,
        "update_check": False,
        "push_url": "",
        "push_token": "",
    })
    config_path.write_text(json.dumps(config, indent=1), encoding="utf-8")
    # Software-update checks stay off in the harness so no outbound calls happen.
    for name in ("argus_update.json", "skynet_update.json", "tailmon_update.json",
                 "merlin_update.json", "agh_update.json"):
        path = data_dir / name
        if path.exists():
            try:
                obj = json.loads(path.read_text(encoding="utf-8"))
                obj["checked_at"] = int(time.time())
                path.write_text(json.dumps(obj, indent=1), encoding="utf-8")
            except Exception:
                pass
    if demo:
        # The demo startup regenerates DATA from build_demo_data.py; make sure
        # the demo config stays synthetic and is not pointed at a real service.
        pass


def wait_health(url: str, timeout=20):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url + "/healthz", timeout=2) as response:
                if response.status == 200:
                    return True
        except Exception as exc:
            last_error = exc
        time.sleep(0.25)
    raise RuntimeError(f"ARGUS did not become healthy at {url}: {last_error}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--demo", action="store_true", help="run in read-only demo mode")
    parser.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: free port)")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--keep", action="store_true", help="keep the temporary DATA directory")
    args = parser.parse_args()

    temp_root = Path(tempfile.mkdtemp(prefix="argus-debug-"))
    data_dir = temp_root / "data"
    data_dir.mkdir()
    proc = None
    try:
        make_debug_data(data_dir, args.demo)
        port = args.port or free_port()
        env = os.environ.copy()
        env.update({
            "DATA": str(data_dir),
            "HOME": str(temp_root),
            "PORT": str(port),
            "ARGUS_DEBUG": "1",
            "ARGUS_UPDATE_CHECK": "0",
            "ROUTER_HOST": "127.0.0.1",
            "SSH_KEY": "/nonexistent/argus-debug-key",
            "PULL_INTERVAL": "86400",
            "LISTS_INTERVAL": "86400",
            "SKYNET_DIR": "",
            "ARGUS_ALLOWED_HOSTS": "127.0.0.1,localhost",
        })
        if args.demo:
            env["ARGUS_DEMO"] = "1"
        else:
            env.pop("ARGUS_DEMO", None)
        proc = subprocess.Popen([sys.executable, str(ROOT / "app.py")],
                                cwd=str(ROOT), env=env)
        url = f"http://{args.host}:{port}"
        wait_health(url)
        mode = "DEMO (writes return 403)" if args.demo else "non-demo (temp config/auth/MCP writable)"
        print(f"ARGUS debug harness: {url}/  [{mode}]")
        print(f"Data:   {data_dir}")
        print("Debug:  ARGUS_DEBUG=1; router/DNS targets are dummy values.")
        print("Press Ctrl-C to stop.")
        sys.stdout.flush()
        proc.wait()
        # Ctrl-C / SIGTERM stops the child; keep the exit code visible.
        return proc.returncode or 0
    except KeyboardInterrupt:
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        if args.keep:
            print(f"Kept debug data: {data_dir}")
        else:
            shutil.rmtree(temp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
