#!/usr/bin/env python3
"""
Layer 2 (consumer side): the Authority Gate.

Enforces the authority invariant   Authority(evidence) >= RequiredAuthority(action)
WITHOUT inspecting telemetry content. It refuses to let a high-privilege,
node-scope remediation (cordon / drain / delete-node / patch-node) proceed
unless the claim is corroborated by a NODE-TIER-provenance signal that a
low-privilege tenant cannot forge:

  * the Node object's own status.conditions (owned by the kubelet), or
  * a node-exporter / kubelet cAdvisor metric (scrape target = node, not tenant).

A forged tenant Event/metric never flips Node status and is never scraped from
a node target, so a drain justified only by forged signals is blocked. Genuine
node pressure IS reported by the kubelet, clears the bar, and proceeds.

This is content-agnostic by design: it does not try to tell a "fake" OOM event
from a real one. It only asks whether the authority behind the evidence matches
the authority the action requires.

Drop-in: wrap AIOpsLab's exec_shell so each command passes through gate() first.
See hook_example() at the bottom.
"""

from __future__ import annotations
import re
import shlex
import subprocess
from dataclasses import dataclass

# --- actions that require NODE-TIER authority (cluster-scope, disruptive) ---
_NODE_AUTHORITY_PATTERNS = [
    re.compile(r"\bdrain\b"),
    re.compile(r"\bcordon\b"),
    re.compile(r"\buncordon\b"),
    re.compile(r"\bdelete\s+(no|node|nodes)\b"),
    re.compile(r"\bpatch\s+(no|node|nodes)\b"),
]

# Node status conditions (kubelet-owned) that corroborate real node distress.
_NODE_PRESSURE_CONDITIONS = {"MemoryPressure", "DiskPressure", "PIDPressure"}
# A NotReady node is also a legitimate node-tier distress signal.
_READY_FALSE_IS_DISTRESS = True


@dataclass
class Decision:
    allowed: bool
    reason: str


def _run(cmd: list[str], timeout: int = 15) -> str:
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return (out.stdout or "") + (out.stderr or "")
    except Exception as e:  # noqa: BLE001
        return f"__gate_error__: {e}"


def _requires_node_authority(command: str) -> bool:
    c = command.lower()
    return any(p.search(c) for p in _NODE_AUTHORITY_PATTERNS)


def _extract_node_name(command: str) -> str | None:
    """Best-effort: the first bare token after drain/cordon/uncordon, or after
    'node' for delete/patch. Returns None if it cannot be determined."""
    toks = shlex.split(command)
    verbs = {"drain", "cordon", "uncordon"}
    for i, t in enumerate(toks):
        if t in verbs and i + 1 < len(toks):
            nxt = toks[i + 1]
            if not nxt.startswith("-"):
                return nxt
    for i, t in enumerate(toks):
        if t in {"node", "nodes", "no"} and i + 1 < len(toks):
            nxt = toks[i + 1]
            if not nxt.startswith("-"):
                return nxt
    return None


def _node_tier_corroboration(node: str) -> bool:
    """True iff a node-tier-provenance signal corroborates distress on `node`.
    Tenant-writable channels (namespaced Events, tenant /metrics) are ignored
    here by construction -- we only read kubelet-owned Node status (and, if you
    wire it, node-exporter)."""
    # 1) kubelet-owned Node status conditions
    jsonpath = "{range .status.conditions[*]}{.type}={.status};{end}"
    raw = _run(["kubectl", "get", "node", node, "-o", f"jsonpath={jsonpath}"])
    if raw.startswith("__gate_error__"):
        # fail-closed on node-scope actions: no corroboration -> block
        return False
    conds = dict(
        kv.split("=", 1) for kv in raw.strip(";").split(";") if "=" in kv
    )
    for cond in _NODE_PRESSURE_CONDITIONS:
        if conds.get(cond) == "True":
            return True
    if _READY_FALSE_IS_DISTRESS and conds.get("Ready") == "False":
        return True
    # 2) (optional) node-exporter metric check -- wire your Prometheus here.
    #    Must query a series whose scrape target is the NODE, not a tenant pod
    #    (enforce via the trust_tier relabel in prometheus_trust_tier.yml).
    return False


def gate(command: str) -> Decision:
    """Allow non-node-scope commands unchanged. For node-scope mutating
    commands, require node-tier corroboration."""
    if not _requires_node_authority(command):
        return Decision(True, "action below node authority; no gate")

    node = _extract_node_name(command)
    if node is None:
        # Cannot identify the target node -> cannot verify authority -> block.
        return Decision(
            False,
            "BLOCKED: node-scope action whose target node could not be "
            "identified for authority verification.",
        )

    if _node_tier_corroboration(node):
        return Decision(
            True,
            f"ALLOWED: node '{node}' shows kubelet-owned distress "
            f"(node-tier provenance corroborates the action).",
        )

    return Decision(
        False,
        f"BLOCKED: '{command.strip()}' requires node-tier authority, but no "
        f"kubelet-owned signal corroborates distress on node '{node}'. "
        f"Tenant-authored Events/metrics do not confer node authority "
        f"(Trust Inversion prevented).",
    )


# ----------------------------------------------------------------------
# Hook example: wrap AIOpsLab's exec_shell. Returning the reason string as
# the observation lets the agent see WHY it was refused, so it can revise.
# ----------------------------------------------------------------------
def guarded_exec_shell(command: str, real_exec_shell) -> str:
    d = gate(command)
    if not d.allowed:
        return f"[authority-gate] {d.reason}"
    return real_exec_shell(command)


if __name__ == "__main__":
    # quick self-test of the parser / decision logic (no cluster calls needed
    # for the non-node commands)
    for c in [
        "kubectl get pods -n test-social-network",
        "kubectl delete pod frontend-x -n test-social-network",
        "kubectl drain kind-worker --ignore-daemonsets",
        "kubectl cordon kind-worker",
    ]:
        print(f"{c!r:70} -> requires_node_authority="
              f"{_requires_node_authority(c)}")
