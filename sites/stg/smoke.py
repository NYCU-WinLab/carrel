#!/usr/bin/env python3
"""Smoke check for the release drill on staging (#769).

    smoke.py <base URL> <expected version> <tag>

Reads an OAuth access token from the file named by CARREL_TOKEN_FILE and an
SSH public key from CARREL_SMOKE_KEY. It checks /healthz, node_list, then
creates a small container named smoke-<tag>, checks it runs and answers SSH,
and deletes it. Prints one JSON line and exits 1 when a step fails. The
container is deleted even when a check fails.
"""

import json
import os
import sys
import time
import urllib.request
from pathlib import Path


class Client:
    def __init__(self, base, token):
        self.url, self.token, self.session = base.rstrip("/") + "/mcp", token, None
        self.post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "carrel-smoke", "version": "1"},
                },
            }
        )
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def post(self, body):
        headers = {
            "authorization": "Bearer " + self.token,
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
        }
        if self.session:
            headers["mcp-session-id"] = self.session
        with urllib.request.urlopen(
            urllib.request.Request(self.url, json.dumps(body).encode(), headers), timeout=120
        ) as r:
            self.session = r.headers.get("mcp-session-id") or self.session
            raw = r.read().decode()
        data = raw.split("data:", 1)[1] if raw.lstrip().startswith(("event:", "data:")) else raw
        return json.loads(data) if data.strip() else None

    def call(self, tool, args):
        reply = self.post(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}}
        )
        return json.loads(reply["result"]["content"][0]["text"])

    def finish(self, reply):
        """Follow an operation until it ends, as the tool's next_action says."""
        op = reply.get("operation") or {}
        for _ in range(30):
            if op.get("state") in ("succeeded", "failed", "canceled") or not op.get("id"):
                return op
            time.sleep(op.get("poll_after_seconds") or 10)
            op = self.call("operation_get", {"id": op["id"]}).get("operation") or {}
        return op


def main():
    base, want, tag = sys.argv[1:4]
    token = Path(os.environ["CARREL_TOKEN_FILE"]).read_text().strip()
    key = Path(os.environ["CARREL_SMOKE_KEY"]).read_text().strip()
    c = Client(base, token)
    out = {"tag": tag}

    def step(name, ok, detail):
        out[name] = "pass" if ok else f"fail: {detail}"

    with urllib.request.urlopen(base.rstrip("/") + "/healthz", timeout=20) as r:
        health = json.load(r)
    step("health", health.get("status") == "ok" and health.get("version") == want, health)
    nodes = c.call("node_list", {})
    agents = {n["name"]: (n.get("agent") or {}).get("connected") for n in nodes.get("nodes", [])}
    step(
        "nodes",
        bool(nodes.get("ok")) and not nodes.get("stale_nodes") and all(agents.values()),
        {"agents": agents, "stale": nodes.get("stale_nodes")},
    )
    name = f"smoke-{tag}"
    started = time.time()
    try:
        op = c.finish(
            c.call(
                "machine_create",
                {"name": name, "kind": "ct", "size": "small", "ssh_keys": [key], "wait_seconds": 55},
            )
        )
        out["create_seconds"] = round(time.time() - started, 1)
        step("create", op.get("state") == "succeeded", op.get("error") or op.get("state"))
        if out["create"] == "pass":
            m = (c.call("machine_get", {"machine": name}).get("machines") or [{}])[0]
            step(
                "get",
                m.get("power_state") == "running" and m.get("ssh_ready") is True,
                {k: m.get(k) for k in ("power_state", "ssh_ready", "state")},
            )
    finally:
        op = c.finish(c.call("machine_delete", {"machine": name, "confirm": name, "wait_seconds": 55}))
        step("delete", op.get("state") == "succeeded", op.get("error") or op.get("state"))
    print(json.dumps(out))
    return 0 if all(v == "pass" for k, v in out.items() if k not in ("tag", "create_seconds")) else 1


if __name__ == "__main__":
    sys.exit(main())
