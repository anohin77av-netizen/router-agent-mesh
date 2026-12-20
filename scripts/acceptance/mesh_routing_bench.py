"""From the repository root run python -m scripts.acceptance.mesh_routing_bench."""
from __future__ import annotations

import argparse
import json
import math
import tempfile
import time
from collections import Counter
from pathlib import Path

from agent_mesh.forum_dispatcher import Dispatcher
from agent_mesh.forum_operator import Operator
from agent_mesh.forum_transport import Transport
from agent_mesh.token_budget import estimate_tokens, tokenizer_mode


class Meter:
    def __init__(self, transport):
        self.transport = transport
        self.calls = Counter()
        self.tokens = 0

    def run(self, agent, run, prompt, session):
        self.calls[agent] += 1
        self.tokens += estimate_tokens(prompt)
        if self.transport:
            raw, session = self.transport.run(agent, run, prompt, session)
        else:
            body = ("VERIFY Correct, startup and cleanup are both covered." if agent == "grok" else
                    "RESULT Check readiness at startup and verify cleanup at shutdown.")
            raw = json.dumps(dict(status="ok", summary=f"F{run[-8:]} {body}", files_modified=[], action_items=[]))
        self.tokens += estimate_tokens(raw)
        return raw, session


def series(folder, workspace, mode, count):
    workers = ["codex", "agy"]
    profiles = {a: ["text"] for a in workers + ["grok"]}
    meter = Meter(Transport(workspace, folder / "runs") if workspace else None)
    op = Operator(folder, workspace or folder, "bench", profiles, meter,
                  routing=dict(mode=mode, max_slots=2, candidates=workers))
    op.open("sample", "Release smoke tests", 1000000, ["text"])
    p = op.write("proposal", topic="sample", key="proposal", text="Use two checks for each service")
    decision = op.write("decision", topic="sample", key="decision", parent=p["seq"], text="Approved")
    d = Dispatcher(op, "sample")
    durations = []
    actions = Counter()
    for i in range(count):
        started = time.perf_counter()
        key = f"task{i}"
        op.write("assign", topic="sample", key=key, parent=decision["seq"], resource=key, task=key,
                 text=f"Name one startup check and one shutdown check for test service {i}.",
                 skill="text", reviewer="grok", **({"assignee": workers[i % 2]} if mode == "off" else {}))
        for _ in range(4):
            event = d.tick()
            action = event.get("action", event["state"])
            actions[action] += 1
            if action == "verify" or event["state"] != "delivered":
                break
        durations.append(round((time.perf_counter() - started) * 1000, 3))
        if action != "verify":
            break  # Preserve uncertain attempts. No automatic retries or new assignments.
    durations.sort()
    return dict(mode=mode, requested=count, attempted=len(durations), reviewer_verified=actions["verify"],
                actions=actions, calls=meter.calls, estimated_prompt_reply_tokens=meter.tokens,
                elapsed_ms=round(sum(durations), 3), p50_ms=durations[math.ceil(0.5 * len(durations))-1],
                p95_ms=durations[math.ceil(0.95 * len(durations))-1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=8, choices=range(1, 21))
    parser.add_argument("--live-workspace", type=Path, help="Uses real configured codex, agy and grok ACP profiles")
    parser.add_argument("--output", type=Path, help="New private state directory required for live runs")
    args = parser.parse_args()
    live = args.live_workspace
    if live and (not live.is_dir() or not args.output or args.output.resolve().is_relative_to(live.resolve())):
        parser.error("use an existing workspace and a separate new --output directory")
    if args.output:
        args.output.mkdir(mode=0o700)
    mode = tokenizer_mode()
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for route in ("off", "adaptive"):
            result = series((args.output or Path(tmp)) / route, live, route, args.count)
            results.append(result)
            if result["reviewer_verified"] != args.count:
                break
    print(json.dumps(dict(backend="live" if live else "scripted", estimator=mode, series=results), indent=2))
    if len(results) != 2 or results[-1]["reviewer_verified"] != args.count:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
