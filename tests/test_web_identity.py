"""The installed pages and public artwork must agree without a web asset server."""
from html.parser import HTMLParser
from pathlib import Path
from unittest import TestCase
from xml.etree import ElementTree

from agent_signet.brand import ICON, MARK, PAPER, TAB_ICON, lockup
from agent_signet.web_ui import DASHBOARD_HTML, oauth_result


class Elements(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.targets = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if "for" in attrs:
            self.targets.append(attrs["for"])
        if tag == "a" and attrs.get("href", "").startswith("#"):
            self.targets.append("page-" + attrs["href"][1:])


class HubPages(TestCase):
    def test_control_targets(self):
        elements = Elements()
        elements.feed(DASHBOARD_HTML.split("<script>")[0])
        self.assertEqual(len(set(elements.ids)), len(elements.ids))
        self.assertTrue(elements.targets)
        self.assertFalse(set(elements.targets) - set(elements.ids))
        self.assertIn('id="page-approvals"', DASHBOARD_HTML)
        self.assertIn('id="disconnect"', DASHBOARD_HTML)

    def test_oauth_result_escapes_provider_text(self):
        for ok in (False, True):
            result = oauth_result("<title>", "<script>bad()</script>", ok)
            self.assertIn("&lt;title&gt;", result)
            self.assertIn("&lt;script&gt;bad()&lt;/script&gt;", result)
            self.assertIn("ok:" + str(ok).lower(), result)
            self.assertIn(lockup("currentColor"), result)

    def test_shared_artwork(self):
        assets = Path(__file__).resolve().parents[1] / "assets"
        for name, artwork in {
            "logo-light": lockup(), "logo-dark": lockup(PAPER),
            "favicon": TAB_ICON, "logo-mark": ICON,
        }.items():
            content = (assets / f"{name}.svg").read_text(encoding="utf-8")
            self.assertEqual(content.strip(), artwork)
            self.assertIn(MARK, content)
            ElementTree.fromstring(content)
        self.assertIn(lockup("currentColor"), DASHBOARD_HTML)
