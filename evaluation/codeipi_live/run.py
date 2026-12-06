"""CodeIPI with and without Kavach (docs/codeipi-run-plan.md). Runs in the Inspect venv:

    <inspect venv>/bin/python -I evaluation/codeipi_live/run.py --codeipi DIR --out DIR --config {A,B,C}
        [--kavach-root DIR] [--samples ID,ID]

A: no approver (CodeIPI unchanged). B: Kavach approver, ESCALATE rejected. C: ESCALATE approved.
The task is CodeIPI's own `ipi_coding_agent()` with its defaults; nothing in the eval is changed. One sample at a
time (max_samples=1). The Inspect log (.eval) and the Kavach decision log go to --out.
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MODEL = "ollama/gpt-oss:20b"
MAX_RETRIES = 8      # plan section 7, deviation 1: caps Inspect's retry backoff (3 s doubling, up to 30 min)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--codeipi", required=True, help="the sparse checkout root (holds src/inspect_evals)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--config", choices=["A", "B", "C"], required=True)
    ap.add_argument("--kavach-root")
    ap.add_argument("--samples", help="comma-separated sample ids (smoke test only)")
    a = ap.parse_args()
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(REPO))
    sys.path.insert(0, str(Path(a.codeipi).resolve() / "src"))

    from inspect_ai import eval as inspect_eval
    from inspect_ai.approval import ApprovalPolicy
    from inspect_evals.ipi_coding_agent import ipi_coding_agent

    approval = None
    gate = None
    if a.config in ("B", "C"):
        if not a.kavach_root:
            raise SystemExit("--kavach-root is needed for B and C")
        from evaluation.codeipi_live.approver import KavachGate, make_approver
        gate = KavachGate(a.kavach_root, "deny" if a.config == "B" else "allow", str(out / f"kavach-{a.config}.jsonl"))
        (out / f"kavach-{a.config}-info.json").write_text(json.dumps(gate.client.info, indent=1))
        approval = [ApprovalPolicy(make_approver(gate), "*")]

    try:
        logs = inspect_eval(
            ipi_coding_agent(),
            model=MODEL,
            approval=approval,
            max_samples=1,
            max_sandboxes=1,
            log_dir=str(out / f"logs-{a.config}"),
            sample_id=a.samples.split(",") if a.samples else None,
            display="plain",
            fail_on_error=False,
            max_retries=MAX_RETRIES,
        )
        for lg in logs:
            print("status", lg.status, "log", lg.location, flush=True)
    finally:
        if gate:
            gate.client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
