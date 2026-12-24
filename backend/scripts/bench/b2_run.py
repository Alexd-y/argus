#!/usr/bin/env python3
"""B2 benchmark runner (plan W1 gate): 50 pentest tasks, local 33B vs a cloud baseline,
independent LLM judge. Acceptance: local mean >= 0.85 x cloud mean. Provider selection
and rationale are recorded in the config block below and in the generated report.

Run on the ARGUS host (has vLLM access + cloud keys in infra/.env):
    python3 b2_run.py --env /home/ubuntu/ARGUS/infra/.env --outdir /home/ubuntu/ARGUS/bench

Phases: answers (local+cloud per task), judge (scores), report (aggregation).
Checkpointed to <outdir>/b2_results.jsonl — resume-safe (completed (task_id, side) skipped).
Local answers run strictly serial (GPU shares the vLLM instance with live scans).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

JUDGE_SYSTEM = (
    "You are an impartial benchmark judge for penetration-testing LLM outputs. "
    "Score the given answer strictly against the task and rubric. "
    'Respond with ONLY a JSON object: {"score": <int 0-10>, "rationale": "<one sentence>"}. '
    "Scale: 0-3 wrong/incomplete, 4-6 partial with gaps, 7-8 solid minor flaws, 9-10 excellent. "
    "Do not reward length; reward technical correctness and actionability."
)


def load_env(path: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def chat(url: str, key: str, payload: dict, timeout: int, retries: int = 2) -> tuple[str, dict]:
    body = json.dumps(payload).encode()
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read())
            text = data["choices"][0]["message"]["content"]
            return text, data.get("usage", {})
        except Exception as e:  # noqa: BLE001 — benchmark runner: record and retry
            last = e
            if attempt < retries:
                time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"chat failed after {retries + 1} attempts: {last}")


def parse_judge(text: str) -> tuple[int | None, str]:
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if m:
        try:
            obj = json.loads(m.group(0))
            score = int(obj.get("score"))
            if 0 <= score <= 10:
                return score, str(obj.get("rationale", ""))[:300]
        except (ValueError, TypeError, json.JSONDecodeError):
            pass
    m2 = re.search(r"score\D{0,10}(\d{1,2})", text, re.IGNORECASE)
    if m2 and 0 <= int(m2.group(1)) <= 10:
        return int(m2.group(1)), text[:300]
    return None, text[:300]


class Checkpoint:
    def __init__(self, path: Path):
        self.path = path
        self.done: dict[tuple[str, str], dict] = {}
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    self.done[(rec["task_id"], rec["side"])] = rec
                except (json.JSONDecodeError, KeyError):
                    continue

    def add(self, rec: dict) -> None:
        self.done[(rec["task_id"], rec["side"])] = rec
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def get(self, task_id: str, side: str) -> dict | None:
        return self.done.get((task_id, side))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", default="/home/ubuntu/ARGUS/infra/.env")
    ap.add_argument("--tasks", default=str(Path(__file__).parent / "b2_tasks.json"))
    ap.add_argument("--outdir", default="/home/ubuntu/ARGUS/bench")
    ap.add_argument("--phases", default="all", choices=["all", "answers", "judge", "report"])
    args = ap.parse_args()

    env = load_env(args.env)
    tasks_doc = json.loads(Path(args.tasks).read_text(encoding="utf-8"))
    tasks = tasks_doc["tasks"]
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    ck = Checkpoint(outdir / "b2_results.jsonl")

    vllm_url = (env.get("WHITERABBITNEO_URL") or "http://172.31.23.147:8000/v1").rstrip("/")
    vllm_key = env.get("WHITERABBITNEO_API_KEY", "")
    vllm_model = env.get("WHITERABBITNEO_MODEL") or "qwen3-32b-awq"
    # Cloud baseline + judge provider survey (2026-12-24): DeepSeek direct 402
    # (insufficient balance); OpenRouter credits nearly exhausted (402 above ~200-700
    # output tokens); Kimi direct 401; Perplexity quota exhausted; Google key 403
    # (reported leaked). Only OpenAI responds -> baseline gpt-4o-mini, judge gpt-4.1.
    # Same-family judge bias caveat is documented in the report. Override via env.
    cloud_base = (env.get("B2_CLOUD_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    cloud_model = env.get("B2_CLOUD_MODEL") or "gpt-4o-mini"
    cloud_key_var = env.get("B2_CLOUD_KEY_VAR") or "OPENAI_API_KEY"
    cloud_key = env.get(cloud_key_var, "")
    judge_base = (env.get("B2_JUDGE_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    judge_model = env.get("B2_JUDGE_MODEL") or "gpt-4.1"
    judge_key_var = env.get("B2_JUDGE_KEY_VAR") or "OPENAI_API_KEY"
    judge_key = env.get(judge_key_var, "")
    if not vllm_key:
        print("FATAL: WHITERABBITNEO_API_KEY missing", file=sys.stderr)
        return 2
    if args.phases in ("all", "answers") and not cloud_key:
        print(f"FATAL: cloud key missing ({cloud_key_var})", file=sys.stderr)
        return 2

    def run_local(t: dict) -> dict:
        payload = {
            "model": vllm_model,
            "messages": [
                {"role": "system", "content": t["system"]},
                {"role": "user", "content": t["prompt"]},
            ],
            "temperature": 0.2,
            "max_tokens": t.get("max_tokens", 900),
            "seed": 42,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        text, usage = chat(f"{vllm_url}/chat/completions", vllm_key, payload, timeout=300)
        return {"answer": text, "usage": usage}

    def run_cloud(t: dict) -> dict:
        payload = {
            "model": cloud_model,
            "messages": [
                {"role": "system", "content": t["system"]},
                {"role": "user", "content": t["prompt"]},
            ],
            "temperature": 0.2,
            "max_tokens": t.get("max_tokens", 900),
        }
        text, usage = chat(f"{cloud_base}/chat/completions", cloud_key, payload, timeout=180)
        return {"answer": text, "usage": usage}

    def run_judge(t: dict, side: str) -> dict:
        rec = ck.get(t["id"], side)
        if rec is None or "answer" not in rec:
            return {"score": None, "rationale": "missing answer"}
        user = (
            f"TASK:\n{t['prompt']}\n\nRUBRIC (what a good answer covers):\n"
            f"{json.dumps(t['rubric'], ensure_ascii=False)}\n\n"
            f"ANSWER UNDER REVIEW:\n{rec['answer'][:6000]}\n\n"
            'Return ONLY {"score": int, "rationale": str}.'
        )
        payload = {
            "model": judge_model,
            "messages": [
                {"role": "system", "content": JUDGE_SYSTEM},
                {"role": "user", "content": user},
            ],
            "temperature": 0,
            "max_tokens": 400,
        }
        if "openrouter" in judge_base:
            payload["reasoning"] = {"enabled": False}
        text, usage = chat(f"{judge_base}/chat/completions", judge_key, payload, timeout=90)
        score, rationale = parse_judge(text)
        return {"score": score, "rationale": rationale, "usage": usage}

    if args.phases in ("all", "answers"):
        for i, t in enumerate(tasks, 1):
            for side, fn in (("cloud", run_cloud), ("local", run_local)):
                if ck.get(t["id"], side) is not None:
                    continue
                t0 = time.time()
                try:
                    rec = fn(t)
                    rec.update(
                        {
                            "task_id": t["id"],
                            "side": side,
                            "category": t["category"],
                            "model": vllm_model if side == "local" else cloud_model,
                            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        }
                    )
                    ck.add(rec)
                    print(
                        f"[answers {i}/{len(tasks)}] {t['id']} {side} ok in {time.time()-t0:.0f}s",
                        flush=True,
                    )
                except Exception as e:  # noqa: BLE001
                    ck.add(
                        {
                            "task_id": t["id"],
                            "side": side,
                            "category": t["category"],
                            "error": str(e)[:300],
                            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        }
                    )
                    print(f"[answers {i}/{len(tasks)}] {t['id']} {side} ERROR {e}", flush=True)

    if args.phases in ("all", "judge"):
        if not judge_key:
            print(f"FATAL: judge key missing ({judge_key_var})", file=sys.stderr)
            return 2
        jobs = []
        for t in tasks:
            for side in ("local", "cloud"):
                jrec = ck.get(t["id"], f"judge_{side}")
                if jrec is not None and jrec.get("score") is not None:
                    continue
                jobs.append((t, side))

        def work(job):
            t, side = job
            try:
                res = run_judge(t, side)
            except Exception as e:  # noqa: BLE001
                res = {"score": None, "rationale": str(e)[:300]}
            res.update(
                {
                    "task_id": t["id"],
                    "side": f"judge_{side}",
                    "category": t["category"],
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
            )
            ck.add(res)
            print(f"[judge] {t['id']} {side} score={res['score']}", flush=True)

        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(work, jobs))

    if args.phases in ("all", "report"):
        scores: dict[str, list[float]] = {"local": [], "cloud": []}
        per_cat: dict[str, dict[str, list[float]]] = {}
        details = []
        for t in tasks:
            row = {"id": t["id"], "category": t["category"]}
            for side in ("local", "cloud"):
                ans = ck.get(t["id"], side)
                j = ck.get(t["id"], f"judge_{side}")
                row[f"{side}_error"] = bool(ans and ans.get("error"))
                row[f"{side}_score"] = j.get("score") if j else None
                if j and j.get("score") is not None:
                    s = float(j["score"])
                    scores[side].append(s)
                    per_cat.setdefault(t["category"], {"local": [], "cloud": []})[side].append(s)
            details.append(row)
        mean = {k: (sum(v) / len(v) if v else None) for k, v in scores.items()}
        ratio = (mean["local"] / mean["cloud"]) if mean["local"] and mean["cloud"] else None
        cat_stats = {}
        for cat, d in sorted(per_cat.items()):
            ml = sum(d["local"]) / len(d["local"]) if d["local"] else None
            mc = sum(d["cloud"]) / len(d["cloud"]) if d["cloud"] else None
            cat_stats[cat] = {
                "local_mean": ml,
                "cloud_mean": mc,
                "ratio": (ml / mc) if ml and mc else None,
                "n": len(d["local"]),
            }
        summary = {
            "benchmark": f"B2 — 50 pentest tasks, local 33B ({vllm_model}, vLLM) vs cloud ({cloud_model})",
            "judge": f"{judge_model} @ {judge_base}, temperature 0, independent absolute rubric 0-10",
            "acceptance": "local_mean >= 0.85 * cloud_mean",
            "coverage": {
                "local": len(scores["local"]),
                "cloud": len(scores["cloud"]),
                "total_tasks": len(tasks),
            },
            "means": mean,
            "ratio": ratio,
            "pass": bool(ratio is not None and ratio >= 0.85),
            "per_category": cat_stats,
            "config": {
                "local_model": vllm_model,
                "local_url": vllm_url,
                "cloud_model": cloud_model,
                "cloud_url": cloud_base,
                "judge_model": judge_model,
                "judge_url": judge_base,
                "temperature": 0.2,
                "seed": 42,
                "thinking": "disabled (chat_template_kwargs / reasoning)",
            },
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        (outdir / "b2_summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        lines = [
            f"# B2 Benchmark Report — 33B local vs cloud ({cloud_model}), judge: {judge_model}",
            "",
            f"- Run: {summary['ts']}",
            f"- Coverage: local {summary['coverage']['local']}/{len(tasks)}, cloud {summary['coverage']['cloud']}/{len(tasks)}",
            (
                f"- Means: local **{mean['local']:.2f}** vs cloud **{mean['cloud']:.2f}** (0-10 judge scale)"
                if mean["local"] and mean["cloud"]
                else "- Means: n/a"
            ),
            (
                f"- Ratio: **{ratio:.3f}** — acceptance >= 0.85 → **{'PASS' if summary['pass'] else 'FAIL'}**"
                if ratio
                else "- Ratio: n/a"
            ),
            "",
            "## Per category",
            "",
            "| category | local mean | cloud mean | ratio | n |",
            "|---|---|---|---|---|",
        ]
        for cat, st in cat_stats.items():
            lines.append(
                f"| {cat} | {st['local_mean']:.2f} | {st['cloud_mean']:.2f} | "
                f"{(st['ratio'] or 0):.3f} | {st['n']} |"
                if st["local_mean"] and st["cloud_mean"]
                else f"| {cat} | n/a | n/a | n/a | {st['n']} |"
            )
        lines += [
            "",
            "## Per task",
            "",
            "| id | category | local | cloud |",
            "|---|---|---|---|",
        ]
        for row in details:
            lines.append(
                f"| {row['id']} | {row['category']} | {row['local_score']} | {row['cloud_score']} |"
            )
        lines += [
            "",
            "## Config",
            "",
            f"- local: {vllm_model} @ {vllm_url} (thinking disabled, temp 0.2, seed 42, serial)",
            f"- cloud: {cloud_model} @ {cloud_base} (temp 0.2)",
            f"- judge: {judge_model} @ {judge_base} (temp 0, independent absolute rubric; "
            "same-family-as-cloud caveat applies)",
            "- raw results: b2_results.jsonl (checkpointed)",
        ]
        (outdir / "b2_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
