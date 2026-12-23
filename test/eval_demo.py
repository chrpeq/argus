#!/usr/bin/env python3
"""Retrieval evaluation on the demo corpus with a recorded query set (no network, no API key).

Indexes `demo/corpus/` into a disposable store, embeds it with the local model, and runs every
query in `demo/queries.json` through hybrid search (`argus search --hybrid`, with the ANN sidecar
and again with the exact vector scan) and through full-text search (`argus search`). Each
observed rank of the planted document must equal its recorded rank, and every recorded hybrid
rank must be 1. It then removes the model from the configuration and checks that hybrid search
fails with the named "model unavailable" error while full-text search returns the same ranks.

usage: python3 test/eval_demo.py --bin target/release --model MODEL_DIR --work DIR [--record]
  --record   write the observed ranks into demo/queries.json instead of comparing

Run it under `unshare --net` (root) to prove that nothing reaches the network.
Prints a JSON summary; exit 0 only when every check passes.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "demo" / "corpus"
QUERIES = ROOT / "demo" / "queries.json"


def argus(bin_dir, config, args, ann=True, check=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
    env["ARGUS_CONFIG"] = str(config)
    if not ann:
        env["ARGUS_ANN_DIR"] = ""
    p = subprocess.run([str(bin_dir / "argus"), *args], env=env, capture_output=True,
                       text=True, timeout=600)
    if check and p.returncode != 0:
        raise SystemExit(f"argus {' '.join(args)} exited {p.returncode}: {p.stderr[:400]}")
    return p


def write_config(work, name, model_dir):
    cfg = {"version": 1, "state_dir": str(work / "state"), "cache_dir": str(work / "cache"),
           "log_dir": str(work / "log"), "capture_policy": str(work / "capture.json"),
           "model_dir": str(model_dir), "corpus": {"roots": [str(CORPUS)]},
           "health": {"units": {}}}
    path = work / name
    path.write_text(json.dumps(cfg, indent=2) + "\n")
    return path


def rank_of(rows, expect):
    for i, row in enumerate(rows, 1):
        if Path(row["path"]).name == expect:
            return i
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--model", required=True, type=Path)
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--record", action="store_true")
    a = ap.parse_args()
    a.work.mkdir(parents=True, exist_ok=False)
    spec = json.loads(QUERIES.read_text())
    limit = str(spec["limit"])
    config = write_config(a.work, "argus.json", a.model)

    argus(a.bin, config, ["migrate", "--init"])
    argus(a.bin, config, ["ann-init"])
    indexed = json.loads(argus(a.bin, config, ["--json", "index", str(CORPUS)]).stdout)
    embedded = json.loads(argus(a.bin, config, ["--json", "embed"]).stdout)
    ann = json.loads(argus(a.bin, config, ["ann-refresh"]).stdout)

    results, failures = [], []
    for q in spec["queries"]:
        hybrid = json.loads(argus(a.bin, config, ["--json", "search", "--hybrid", q["query"],
                                                   "-n", limit]).stdout)
        exact = json.loads(argus(a.bin, config, ["--json", "search", "--hybrid", q["query"],
                                                  "-n", limit], ann=False).stdout)
        fts = json.loads(argus(a.bin, config, ["--json", "search", q["query"], "-n", limit]).stdout)
        row = {"id": q["id"], "expect": q["expect"], "hybrid_rank": rank_of(hybrid, q["expect"]),
               "exact_rank": rank_of(exact, q["expect"]), "fts_rank": rank_of(fts, q["expect"]),
               "vector_degraded": any(r.get("vector_degraded") for r in hybrid)}
        results.append(row)
        if a.record:
            q["hybrid_rank"], q["fts_rank"] = row["hybrid_rank"], row["fts_rank"]
            continue
        for key in ("hybrid_rank", "fts_rank"):
            if row[key] != q[key]:
                failures.append(f"{q['id']}: {key} {row[key]} != recorded {q[key]}")
        if row["exact_rank"] != row["hybrid_rank"]:
            failures.append(f"{q['id']}: exact-scan rank {row['exact_rank']} != ANN rank {row['hybrid_rank']}")
        if q["hybrid_rank"] != 1:
            failures.append(f"{q['id']}: recorded hybrid rank is {q['hybrid_rank']}, not 1")
        if row["vector_degraded"]:
            failures.append(f"{q['id']}: hybrid answer was vector-degraded")

    # Model absent: hybrid refuses with the named error, full-text answers with the same ranks.
    absent = write_config(a.work, "argus-no-model.json", a.work / "no-model")
    absent_checks = []
    for q, row in zip(spec["queries"], results):
        p = argus(a.bin, absent, ["--json", "search", "--hybrid", q["query"], "-n", limit],
                  check=False)
        named = p.returncode == 69 and "model unavailable" in p.stderr and not p.stdout
        fts = json.loads(argus(a.bin, absent, ["--json", "search", q["query"], "-n", limit]).stdout)
        same = rank_of(fts, q["expect"]) == row["fts_rank"]
        absent_checks.append({"id": q["id"], "hybrid_exit": p.returncode, "named_error": named,
                              "fts_rank": rank_of(fts, q["expect"]), "fts_same": same})
        if not named:
            failures.append(f"{q['id']}: model-absent hybrid exit {p.returncode}, stderr {p.stderr[:120]!r}")
        if not same:
            failures.append(f"{q['id']}: model-absent full-text rank differs")

    if a.record:
        QUERIES.write_text(json.dumps(spec, indent=2) + "\n")
    summary = {
        "corpus_files": indexed["indexed"], "embedded_chunks": embedded["embedded"],
        "ann": ann["state"], "queries": len(results),
        "hybrid_rank_1": sum(r["hybrid_rank"] == 1 for r in results),
        "exact_rank_1": sum(r["exact_rank"] == 1 for r in results),
        "fts_found": sum(r["fts_rank"] is not None for r in results),
        "fts_rank_1": sum(r["fts_rank"] == 1 for r in results),
        "model_absent_named_errors": sum(c["named_error"] for c in absent_checks),
        "model_absent_fts_same": sum(c["fts_same"] for c in absent_checks),
        "results": results, "model_absent": absent_checks,
        "recorded": a.record, "failures": failures,
    }
    print(json.dumps(summary, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
