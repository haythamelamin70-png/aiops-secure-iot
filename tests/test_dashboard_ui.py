"""Keep dashboard controls, navigation and the public/private data split intact."""
from html.parser import HTMLParser
from pathlib import Path
import shutil
import subprocess

import pytest

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard"


class Page(HTMLParser):
    def __init__(self, filename):
        super().__init__()
        self.ids = []
        self.anchors = []
        self.scripts = []
        self.in_script = False
        self.feed((DASHBOARD / filename).read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "a" and attrs.get("href", "").startswith("#"):
            self.anchors.append(attrs["href"][1:])
        if tag == "script":
            self.in_script = True

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            self.scripts.append(data)


def test_dashboard_navigation_and_data_boundary():
    public = Page("public.html")
    private = Page("index.html")
    for page in (public, private):
        assert len(page.ids) == len(set(page.ids))
        assert set(page.anchors) <= set(page.ids)
    assert {"metric", "filter", "reporting", "missing", "readings", "refresh", "plot"} <= set(public.ids)
    assert {"admin-token", "run-agents", "approvals-table", "security-table", "iot-table",
            "assistant-ask", "agent-report", "logout", "lock-notice"} <= set(private.ids)
    script = "\n".join(public.scripts)
    assert 'fetch("/api/public/demo"' in script
    assert "/api/summary" not in script and "/api/session" not in script
    assert "X-Admin-Token" not in script and "innerHTML" not in script


@pytest.mark.parametrize("filename", ["public.html", "index.html"])
def test_dashboard_javascript_syntax(filename, tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js unavailable")
    script_path = tmp_path / "dashboard.js"
    script_path.write_text("\n".join(Page(filename).scripts), encoding="utf-8")
    subprocess.run([node, "--check", str(script_path)], check=True, capture_output=True)
