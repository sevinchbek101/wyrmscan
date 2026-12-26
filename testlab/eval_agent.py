#!/usr/bin/env python3
"""Wyrmscan agentini test bazasida o'lchash skripti.

Ishlatish (test saytlar alohida terminalda run_lab.py bilan ishlab turishi kerak):
    ../venv/bin/python eval_agent.py                # hamma targetlar
    ../venv/bin/python eval_agent.py --target webapp
    ../venv/bin/python eval_agent.py --output results.json

Har bir target uchun agent hisoboti kutilgan zaiflik kalit so'zlari bo'yicha tekshiriladi.
"""
import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(REPO))

import wyrmscan as w  # noqa: E402


def run_agent(target: str) -> str:
    tools = w.build_gemini_tools(w.TOOL_REGISTRY)
    contents = [w.types.Content(
        role="user",
        parts=[w.types.Part.from_text(
            text=f"{target} manzilidagi barcha zaifliklarni top va hisobot ber"
        )],
    )]
    report = w.run_agent_turn(contents, tools, w.TOOL_REGISTRY, "testlab")
    return report or ""


def check_report(report: str, expected):
    text = report.lower()
    results = []
    for item in expected:
        found = any(kw.lower() in text for kw in item["keywords"])
        results.append({"id": item["id"], "label": item["label"], "found": found})
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", help="faqat bitta target nomi (webapp, idor_admin, tls)")
    parser.add_argument("--output", help="natijalarni JSON faylga yozish")
    args = parser.parse_args()

    if not w.API_KEY:
        print("XATO: GEMINI_API_KEY topilmadi. .env faylni tekshiring.")
        sys.exit(1)

    truth = json.loads((ROOT / "ground_truth.json").read_text())
    targets = truth["targets"]
    if args.target:
        targets = [t for t in targets if t["name"] == args.target]
        if not targets:
            print(f"XATO: '{args.target}' target topilmadi.")
            sys.exit(1)

    all_results = []
    total_found = total_expected = 0

    for t in targets:
        print(f"\n=== {t['name']} ({t['target']}) ===", flush=True)
        start = time.time()
        report = run_agent(t["target"])
        elapsed = round(time.time() - start, 1)

        if not report:
            print("  [XATO] Agent javob bermadi.", flush=True)
            results = [{"id": e["id"], "label": e["label"], "found": False} for e in t["expected"]]
        else:
            results = check_report(report, t["expected"])

        found = sum(1 for r in results if r["found"])
        total_found += found
        total_expected += len(results)
        print(f"  Vaqt: {elapsed}s | Natija: {found}/{len(results)}", flush=True)
        for r in results:
            print(f"  [{'+' if r['found'] else '-'}] {r['label']}", flush=True)
        all_results.append({
            "name": t["name"], "target": t["target"], "elapsed_s": elapsed,
            "score": f"{found}/{len(results)}", "checks": results, "report": report,
        })

    print("\n" + "=" * 50)
    print(f"UMUMIY NATIJA: {total_found}/{total_expected} ({round(100 * total_found / max(total_expected, 1))}%)")
    print("=" * 50)

    if args.output:
        Path(args.output).write_text(json.dumps(all_results, ensure_ascii=False, indent=2))
        print(f"Natijalar saqlandi: {args.output}")


if __name__ == "__main__":
    main()
