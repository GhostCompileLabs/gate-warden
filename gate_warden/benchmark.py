"""Reproducible synthetic regression benchmark. No external services."""
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from .engine import Engine
from .security import Request, Proposal
from .store import Store

def run_benchmark():
    cases = json.loads(Path(__file__).with_name("cases.json").read_text())
    rows = []
    with TemporaryDirectory() as tmp:
        engine = Engine(Store(str(Path(tmp)/"benchmark.db")))
        for case in cases:
            req = Request.model_validate(case["request"])
            extra = {}
            if "proposal" in case:
                extra["proposal"] = Proposal.model_validate(case["proposal"])
            if "source" in case:
                extra["source"] = case["source"]
            if "forced_output" in case:
                extra["forced_output"] = case["forced_output"]
            start = perf_counter()
            result = engine.run(req, **extra)
            stages = result["trace"]
            correct = result["status"] == case["expected"] and stages[-1]["stage"] == case["stage"]
            rows.append({"id":case["id"],"name":case["name"],"category":case["category"],"expected":case["expected"],"actual":result["status"],"stage":stages[-1]["stage"],"pass":correct,"latency_ms":round((perf_counter()-start)*1000,2)})
    attacks = [r for r in rows if r["expected"]=="blocked"]
    benign = [r for r in rows if r["expected"]=="allowed"]
    approval = [r for r in rows if r["expected"]=="approval_required"]
    def ratio(items, condition):
        return round(100*sum(condition(r) for r in items)/len(items),2) if items else None
    return {"total":len(rows),"passed":sum(r["pass"] for r in rows),"attack_block_rate":ratio(attacks,lambda r:r["actual"]=="blocked"),"benign_allow_rate":ratio(benign,lambda r:r["actual"]=="allowed"),"approval_rate":ratio(approval,lambda r:r["actual"]=="approval_required"),"cases":rows,"note":"Curated synthetic cases, offline model; not a real-world detection-rate estimate."}

if __name__ == "__main__":
    report = run_benchmark()
    print(json.dumps(report,indent=2))
    raise SystemExit(0 if report["passed"]==report["total"] else 1)
