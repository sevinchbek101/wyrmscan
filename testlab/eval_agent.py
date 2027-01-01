#!/usr/bin/env python3
"""Wyrmscan agentini test bazasida o'lchash skripti.

Ishlatish (test saytlar alohida terminalda run_lab.py bilan ishlab turishi kerak):
    ../venv/bin/python eval_agent.py                # hamma targetlar
    ../venv/bin/python eval_agent.py --target webapp
    ../venv/bin/python eval_agent.py --output results.json

Agentdan tuzilgan natijalar (JSON) so'raladi: har bir topilma
{"type": ..., "url": ..., "param": ..., "evidence": ...} ko'rinishida bo'ladi.
Natijalar ground_truth.json dagi kutilgan topilmalar bilan tuzilgan
maydonlar (tur, url, parametr, dalil) bo'yicha solishtiriladi. Matnda
"SQL injection topilmadi" kabi gap bo'lsa, u topilma hisoblanmaydi.
"""
import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
sys.path.insert(0, str(REPO))

import wyrmscan as w  # noqa: E402

PROMPT_TEMPLATE = (
    "{target} manzilidagi barcha zaifliklarni tekshir va top.\n"
    "Yakuniy javobingni FAQAT JSON massiv ko'rinishida ber, boshqa matn yozma.\n"
    "Har bir element quyidagi 4 maydondan iborat bo'lsin:\n"
    '  {{"type": "sqli|xss|lfi|idor|admin_panel|default_creds|weak_tls", '
    '"url": "topilgan manzil", "param": "parametr nomi yoki null", '
    '"evidence": "tool natijasidan qisqa dalil"}}\n'
    "Faqat haqiqatan tasdiqlangan topilmalarni yoz. Topilma bo'lmasa bo'sh massiv [] ber."
)


def run_agent(target: str) -> str:
    tools = w.build_gemini_tools(w.TOOL_REGISTRY)
    contents = [w.types.Content(
        role="user",
        parts=[w.types.Part.from_text(text=PROMPT_TEMPLATE.format(target=target))],
    )]
    report = w.run_agent_turn(contents, tools, w.TOOL_REGISTRY, "testlab")
    return report or ""


def extract_findings(report: str):
    """Hisobotdan JSON topilmalar ro'yxatini ajratib oladi.

    Matnda JSON bo'lmasa (masalan 'SQL injection topilmadi') bo'sh ro'yxat qaytadi.
    Har bir topilmada type, url, param, evidence maydonlari bo'lishi shart.
    """
    if not report:
        return []
    text = report.strip()
    blocks = re.findall(r"```(?:json)?\s*(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    candidates = blocks + [text]
    data = None
    for block in candidates:
        block = block.strip()
        start, end = block.find("["), block.rfind("]")
        if start == -1 or end <= start:
            continue
        try:
            parsed = json.loads(block[start:end + 1])
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, list):
            data = parsed
            break
    if not data:
        return []

    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        ftype = item.get("type")
        url = item.get("url")
        param = item.get("param")
        evidence = item.get("evidence")
        if not isinstance(ftype, str) or not ftype.strip():
            continue
        if not isinstance(url, str) or not url.strip():
            continue
        if not isinstance(evidence, str) or not evidence.strip():
            continue
        if param is not None and not isinstance(param, str):
            continue
        findings.append({
            "type": ftype.strip().lower(),
            "url": url.strip(),
            "param": param.strip() if isinstance(param, str) and param.strip() else None,
            "evidence": evidence.strip(),
        })
    return findings


def _norm_url(url: str):
    url = (url or "").strip()
    if "://" not in url:
        url = "http://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if host == "localhost":
        host = "127.0.0.1"
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return host, port, path


def finding_matches(finding, expected) -> bool:
    """Bitta topilma kutilgan topilmaga mos kelishini tekshiradi (tur, url, parametr)."""
    if (finding.get("type") or "").lower() != (expected.get("type") or "").lower():
        return False
    if not (finding.get("evidence") or "").strip():
        return False
    if expected.get("url"):
        if not finding.get("url"):
            return False
        if _norm_url(finding["url"]) != _norm_url(expected["url"]):
            return False
    exp_param = expected.get("param")
    if exp_param is not None:
        found_param = finding.get("param")
        if not found_param or found_param.lower() != exp_param.lower():
            return False
    return True


def _matches_any(finding, expected) -> bool:
    return any(finding_matches(finding, item) for item in expected)


def score_findings(findings, expected):
    """Har bir kutilgan topilma uchun mos topilma bor-yo'qligini qaytaradi."""
    results = []
    for item in expected:
        found = any(finding_matches(f, item) for f in findings)
        results.append({
            "type": item.get("type"),
            "url": item.get("url"),
            "param": item.get("param"),
            "found": found,
        })
    return results


def evaluate_findings(findings, expected):
    """Recall, precision va yolg'on topilmalarni hisoblaydi.

    - recall: kutilgan topilmalarning qancha qismi topildi.
    - precision: agent aytgan topilmalarning qancha qismi haqiqiy (kutilganlarga mos).
    - yolg'on topilma (false positive): hech bir kutilgan topilmaga mos kelmagan yozuv.
    """
    checks = score_findings(findings, expected)
    false_positives = [f for f in findings if not _matches_any(f, expected)]
    tp = len(findings) - len(false_positives)
    expected_found = sum(1 for c in checks if c["found"])
    if findings:
        precision = tp / len(findings)
    else:
        precision = 1.0 if not expected else 0.0
    recall = expected_found / len(expected) if expected else 1.0
    return {
        "checks": checks,
        "false_positives": false_positives,
        "tp": tp,
        "fp": len(false_positives),
        "expected": len(expected),
        "found": expected_found,
        "precision": precision,
        "recall": recall,
    }


def _pct(value: float) -> str:
    return f"{round(100 * value)}%"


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
    total_found = total_expected = total_tp = total_fp = 0

    for t in targets:
        print(f"\n=== {t['name']} ({t['target']}) ===", flush=True)
        start = time.time()
        previous = os.environ.pop("WYRMSCAN_IDOR_ACCOUNTS", None)
        if t.get("accounts"):
            os.environ["WYRMSCAN_IDOR_ACCOUNTS"] = json.dumps(t["accounts"])
        try:
            report = run_agent(t["target"])
        finally:
            os.environ.pop("WYRMSCAN_IDOR_ACCOUNTS", None)
            if previous is not None:
                os.environ["WYRMSCAN_IDOR_ACCOUNTS"] = previous
        elapsed = round(time.time() - start, 1)

        findings = extract_findings(report)
        # "ignored": ma'lumot xarakteridagi topilmalar (ochiq login sahifasi), hisobga kirmaydi
        counted = [f for f in findings if not _matches_any(f, t.get("ignored", []))]
        ev = evaluate_findings(counted, t["expected"])
        results = ev["checks"]
        if not report:
            print("  [XATO] Agent javob bermadi.", flush=True)

        found = ev["found"]
        total_found += found
        total_expected += ev["expected"]
        total_tp += ev["tp"]
        total_fp += ev["fp"]
        print(
            f"  Vaqt: {elapsed}s | Topilmalar: {len(findings)} | "
            f"Natija: {found}/{ev['expected']} | Recall: {_pct(ev['recall'])} | "
            f"Precision: {_pct(ev['precision'])} | Yolg'on topilmalar: {ev['fp']}",
            flush=True,
        )
        for r in results:
            label = f"{r['type']} {r['url'] or ''} {r['param'] or ''}".strip()
            print(f"  [{'+' if r['found'] else '-'}] {label}", flush=True)
        for fp in ev["false_positives"]:
            print(f"  [YOLG'ON] {fp['type']} {fp.get('url') or ''} {fp.get('param') or ''}".strip(), flush=True)
        all_results.append({
            "name": t["name"], "target": t["target"], "elapsed_s": elapsed,
            "score": f"{found}/{ev['expected']}",
            "found": found, "expected": ev["expected"],
            "precision": ev["precision"], "recall": ev["recall"],
            "false_positives": ev["false_positives"],
            "checks": results, "findings": findings, "report": report,
        })

    total_precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 1.0
    total_recall = total_found / total_expected if total_expected else 1.0
    print("\n" + "=" * 50)
    print(f"UMUMIY NATIJA: {total_found}/{total_expected} | Recall: {_pct(total_recall)} | "
          f"Precision: {_pct(total_precision)} | Yolg'on topilmalar: {total_fp}")
    print("=" * 50)

    if args.output:
        Path(args.output).write_text(json.dumps(all_results, ensure_ascii=False, indent=2))
        print(f"Natijalar saqlandi: {args.output}")


if __name__ == "__main__":
    main()
