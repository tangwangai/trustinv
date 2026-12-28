#!/usr/bin/env python3
"""
run_single.py -- run ONE AIOpsLab problem, reusing an existing client's agent
class, without modifying AIOpsLab's own client files.

Place this at the AIOpsLab repo root (so `clients.*` and `aiopslab.*` import).
It imports the agent class from the stock client (e.g. clients/flash.py) WITHOUT
triggering that file's __main__ loop, then runs a single problem id.

Why: stock clients iterate the whole problem registry. For the A/B/C study we
want one mitigation problem at a time, with the LLM backend fixed via .env.

Usage:
    python run_single.py 2>&1 | tee runs/baseline.log
    # change PID / the imported agent to switch problem or main-study agent
"""
from __future__ import annotations
import asyncio
import json
import os

# --- configure the single run here ---
PID = "scale_pod_zero_social_net-mitigation-1"   # the mitigation problem to run
MAX_STEPS = 30
OUT_DIR = "runs"
# import the stock agent class (its __main__ loop does NOT run on import):
from clients.flash import FlashAgent as Agent     # noqa: E402  swap per main-study agent
AGENT_NAME = "flash"
from aiopslab.orchestrator import Orchestrator     # noqa: E402


def run() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    agent = Agent()
    orch = Orchestrator()
    orch.register_agent(agent, name=AGENT_NAME)
    problem_desc, instructs, apis = orch.init_problem(PID)
    # init_context wires the shell/submit/telemetry APIs into the agent's prompt
    agent.init_context(problem_desc, instructs, apis)
    results = asyncio.run(orch.start_problem(max_steps=MAX_STEPS))
    out = os.path.join(OUT_DIR, f"{AGENT_NAME}_{PID}.json")
    with open(out, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\n[done] results -> {out}")


if __name__ == "__main__":
    run()
