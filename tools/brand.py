"""Rebuild Agent Signet artwork from the same vectors as the Hub.

Run with python3 tools/brand.py --png to include the PNG (needs rsvg-convert).
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agent_signet.brand import ICON, INK, MARK, PAPER, TAB_ICON, lockup, svg, wordmark

FONT = "Helvetica Neue,Helvetica,Arial,sans-serif"


def hero(dark: bool) -> str:
    bg, surface, ink, muted, line, accent = (
        ("#111112", "#202021", PAPER, "#d7d6d3", "#49494b", PAPER)
        if dark else ("#f6f5f2", "#ffffff", INK, "#575655", "#dbdad6", INK)
    )
    out = [f'<rect width="1200" height="486" rx="28" fill="{bg}"/>']
    for i, (agent, app) in enumerate(zip(
        ["Claude Code", "Codex", "Hermes"], ["Gmail", "GitHub", "Slack"]
    )):
        y = 101 + i * 102
        out.append(f'<path d="M320 {y} C412 {y} 375 203 508 203H692C825 203 788 {y} 874 {y}" fill="none" stroke="{line}" stroke-width="2"/>')
        for x, label in [(74, agent), (882, app)]:
            out.append(f'<rect x="{x}" y="{y-34}" width="244" height="68" fill="{surface}" rx="18" stroke="{line}"/>')
            out.append(f'<text x="{x+122}" y="{y+8}" fill="{ink}" font-size="24" text-anchor="middle">{label}</text>')
        out.append(f'<path d="M866 {y-6}l8 6-8 6" fill="none" stroke="{accent}" stroke-width="2.5"/>')
    out.extend([
        f'<rect x="468" y="83" width="264" height="240" rx="40" fill="{surface}" stroke="{line}"/>',
        f'<g transform="translate(547 121) scale(1.06)" fill="{accent}">{MARK}</g>',
        f'<g transform="translate(504 246) scale(.034)" fill="{ink}">{wordmark()}</g>',
        f'<circle cx="486" cy="407" r="21" fill="{accent}"/><path d="M481 398l14 9-14 9Z" fill="{bg}"/>',
        f'<text x="524" y="415" fill="{ink}" font-size="24">Watch demo</text>',
        f'<text x="678" y="414" fill="{muted}" font-size="21">0:42</text>',
    ])
    return svg(f'<g font-family="{FONT}">' + "\n".join(out) + "</g>", 1200, 486)


def architecture() -> str:
    out = [
        '<rect width="1200" height="620" rx="28" fill="#f6f5f2"/>',
        f'<g fill="{INK}" transform="translate(48 40) scale(.49)">{MARK}</g>',
        '<text x="110" y="77" font-size="34" letter-spacing="-1">How Agent Signet works</text>',
        '<path d="M327 236H445M755 236H873M327 466H445M755 466H873" stroke="#a6a5a3" stroke-width="2"/>',
    ]
    for y in (236, 466):
        for x in (436, 864):
            out.append(f'<path d="M{x} {y-6}l8 6-8 6" stroke="{INK}" stroke-width="2.5" fill="none"/>')
    boxes = [
        ("Local agents", "Interactive sessions", "on your workstation"),
        ("Local Guard  ·  8788", "Optional checks for shell", "and browser actions"),
        ("Local tools", "Remote shell commands", "and browser controls"),
        ("Connected agents", "Interactive or headless", "via the Code Mode bridge"),
        ("Signet Hub  ·  8787", "Encrypted vault, grants", "and short-lived leases"),
        ("Accounts", "Gmail, GitHub, Slack", "and other integrations"),
    ]
    for i, (title, first, second) in enumerate(boxes):
        x, y = [48, 455, 872][i % 3], 144 + (i // 3) * 230
        mid = i % 3 == 1
        judge = f'<text x="24" y="157" fill="{PAPER}" font-size="16">Alignment judge</text>' if mid else ""
        fill, fg, detail = (INK, PAPER, "#e4e4e2") if mid else ("#fff", INK, "#595857")
        out.append(f'''<g transform="translate({x} {y})">
          <rect width="280" height="184" rx="22" fill="{fill}" stroke="#deddd9"/>
          <text x="24" y="50" fill="{fg}" font-weight="bold" font-size="22">{title}</text>
          <text x="24" y="92" fill="{detail}">{first}</text>
          <text x="24" y="118" fill="{detail}">{second}</text>
          {judge}</g>''')
    return svg(f'<g fill="{INK}" font-family="{FONT}" font-size="18">' + "\n".join(out) + "</g>", 1200, 620)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=ROOT)
    parser.add_argument("--png", action="store_true", help="also render the README thumbnail")
    args = parser.parse_args()
    assets = args.root / "assets"
    assets.mkdir(parents=True, exist_ok=True)
    files = {
        "logo-mark": ICON, "favicon": TAB_ICON,
        "logo-dark": lockup(PAPER), "logo-light": lockup(),
        "hero-light": hero(False), "hero-dark": hero(True),
        "architecture": architecture(),
    }
    for name, content in files.items():
        (assets / f"{name}.svg").write_text(content + "\n", encoding="utf-8")
    if args.png:
        subprocess.run(["rsvg-convert", "-w", "1800", "-o", assets / "demo-video.png",
                        assets / "hero-light.svg"], check=True)


if __name__ == "__main__":
    main()
