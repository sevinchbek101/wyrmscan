import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import wyrmscan as w  # noqa: E402


def test_secrets_hidden():
    for text, secret in [
        ('{"password": "qwerty12"}', "qwerty12"),
        ("Authorization: Bearer abc123def", "abc123def"),
        ("GEMINI_API_KEY=abc123", "abc123"),
        ("http://admin:s3cret@site.uz/", "s3cret"),
        ("id 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c", "9f8a7b6c5d4e"),
    ]:
        assert secret not in w.redact_secrets(text), text


def test_ordinary_url_kept():
    url = "http://example.com/administrator/backup/index.php?page=2"
    assert w.redact_secrets(url) == url
