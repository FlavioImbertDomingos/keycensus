"""docs/EXAMPLES.md: every command on the page gives the output the page shows."""

import importlib.util
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("examples_build", REPO / "docs/examples/build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


def test_the_page_shows_what_the_commands_print(monkeypatch):
    monkeypatch.chdir(REPO)
    text = build.PAGE.read_text(encoding="utf-8")
    assert len(build.BLOCK.findall(text)) == 6
    # the days left until a date change every day; nothing on the page may show them
    assert "days_left" not in text
    assert build.page() == text, "run: python docs/examples/build.py"


def test_the_servers_are_made_up():
    for f in (REPO / "docs/examples").glob("*/inventory.json"):
        assets = json.dumps(json.loads(f.read_text(encoding="utf-8"))["assets"])
        hosts = set(re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|app|systems|ai|org|net)\b", assets))
        assert not hosts - {"docker.elastic.co"}, (f, hosts)
