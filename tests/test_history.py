"""API xatosidan keyin suhbat tarixi navbat boshiga qaytadi."""
import sys
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wyrmscan as w  # noqa: E402


def test_history_rolled_back_after_api_error_mid_turn(monkeypatch):
    call = w.types.Content(role="model", parts=[w.types.Part.from_function_call(name="x", args={})])
    replies = [NS(candidates=[NS(content=call)]), None]
    monkeypatch.setattr(w, "call_llm", lambda *a: replies.pop(0))
    old = w.types.Content(role="model", parts=[w.types.Part.from_text(text="oldingi")])
    contents = [old]
    assert w.run_user_turn(contents, "salom", [], {}, "test") is None
    assert contents == [old]
