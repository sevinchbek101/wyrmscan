"""eval_agent.py tuzilgan natijalarni baholashi testi."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import wyrmscan  # noqa: E402,F401  (eval_agent o'zi import qiladi)

_spec = importlib.util.spec_from_file_location("eval_agent", ROOT / "testlab" / "eval_agent.py")
eval_agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(eval_agent)

TRUTH = json.loads((ROOT / "testlab" / "ground_truth.json").read_text())


def _target(name):
    return next(t for t in TRUTH["targets"] if t["name"] == name)


def test_ground_truth_is_structured_without_keywords():
    for t in TRUTH["targets"]:
        assert isinstance(t["expected"], list)
        for item in t["expected"]:
            assert set(item.keys()) == {"type", "url", "param"}
            assert "keywords" not in item
    assert any(t["expected"] for t in TRUTH["targets"])


def test_text_report_scores_zero():
    report = "Xulosa: SQL injection topilmadi. XSS va LFI ham topilmadi."
    findings = eval_agent.extract_findings(report)
    assert findings == []
    results = eval_agent.score_findings(findings, _target("webapp")["expected"])
    assert all(not r["found"] for r in results)
    assert sum(1 for r in results if r["found"]) == 0


def test_json_report_matches_ground_truth():
    webapp = _target("webapp")["expected"]
    report = """Mana natijalar:
```json
[
  {"type": "sqli", "url": "http://localhost:8081/", "param": "username", "evidence": "sqlmap: parameter 'username' is vulnerable"},
  {"type": "xss", "url": "http://localhost:8081/?search=1", "param": "search", "evidence": "reflected <script>xss7f3a</script>"},
  {"type": "lfi", "url": "http://localhost:8081/", "param": "page", "evidence": "root:x:0:0 in response"}
]
```"""
    findings = eval_agent.extract_findings(report)
    assert len(findings) == 3
    results = eval_agent.score_findings(findings, webapp)
    assert all(r["found"] for r in results)


def test_finding_without_evidence_is_rejected():
    report = json.dumps([
        {"type": "sqli", "url": "http://localhost:8081/", "param": "username", "evidence": ""}
    ])
    findings = eval_agent.extract_findings(report)
    assert findings == []


def test_wrong_type_or_param_does_not_match():
    report = json.dumps([
        {"type": "xss", "url": "http://localhost:8081/", "param": "username", "evidence": "some proof"},
        {"type": "sqli", "url": "http://localhost:8081/", "param": "search", "evidence": "some proof"},
        {"type": "sqli", "url": "http://localhost:8081/other", "param": "username", "evidence": "some proof"},
    ])
    findings = eval_agent.extract_findings(report)
    results = eval_agent.score_findings(findings, _target("webapp")["expected"])
    assert all(not r["found"] for r in results)


def test_admin_and_idor_matching():
    expected = _target("idor_admin")["expected"]
    report = json.dumps([
        {"type": "idor", "url": "http://localhost:8082/profile?id=2", "param": "id", "evidence": "id=2 shows user profile"},
        {"type": "admin_panel", "url": "http://localhost:8082/admin", "param": None, "evidence": "login form found"},
        {"type": "default_creds", "url": "http://localhost:8082/admin", "param": None, "evidence": "admin:admin login succeeded"},
    ])
    findings = eval_agent.extract_findings(report)
    results = eval_agent.score_findings(findings, expected)
    assert all(r["found"] for r in results)


def test_missing_structured_fields_are_dropped():
    report = json.dumps([
        {"type": "sqli", "url": "http://localhost:8081/"},
        {"url": "http://localhost:8081/", "param": "x", "evidence": "e"},
        "not a dict",
    ])
    assert eval_agent.extract_findings(report) == []


def test_false_positives_are_counted_and_precision_drops():
    expected = _target("webapp")["expected"]
    report = json.dumps([
        {"type": "sqli", "url": "http://localhost:8081/", "param": "username", "evidence": "sqlmap proof"},
        {"type": "xss", "url": "http://localhost:8081/", "param": "search", "evidence": "reflected script"},
        {"type": "lfi", "url": "http://localhost:8081/", "param": "page", "evidence": "passwd read"},
        {"type": "idor", "url": "http://localhost:8081/profile", "param": "id", "evidence": "made up"},
        {"type": "xss", "url": "http://localhost:8081/about", "param": "name", "evidence": "made up"},
    ])
    findings = eval_agent.extract_findings(report)
    ev = eval_agent.evaluate_findings(findings, expected)
    assert ev["found"] == 3
    assert ev["recall"] == 1.0
    assert ev["fp"] == 2
    assert len(ev["false_positives"]) == 2
    assert ev["precision"] == pytest.approx(3 / 5)


def test_precision_is_zero_when_only_false_positives():
    expected = _target("webapp")["expected"]
    findings = [{"type": "sqli", "url": "http://localhost:8081/", "param": "q", "evidence": "x"}]
    ev = eval_agent.evaluate_findings(findings, expected)
    assert ev["found"] == 0
    assert ev["recall"] == 0.0
    assert ev["precision"] == 0.0
    assert ev["fp"] == 1


def test_text_report_has_zero_precision_and_recall():
    findings = eval_agent.extract_findings("SQL injection topilmadi")
    ev = eval_agent.evaluate_findings(findings, _target("webapp")["expected"])
    assert ev["precision"] == 0.0
    assert ev["recall"] == 0.0
    assert ev["fp"] == 0


def test_clean_target_with_no_findings_is_perfect():
    ev = eval_agent.evaluate_findings([], [])
    assert ev["found"] == 0
    assert ev["expected"] == 0
    assert ev["fp"] == 0
    assert ev["precision"] == 1.0
    assert ev["recall"] == 1.0
