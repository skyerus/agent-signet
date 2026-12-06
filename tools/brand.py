"""Minimalist geometric brand generator for Agent Signet.

Design principles:
- Deep ink (#0b0e12) and mineral paper (#f5f4f0) grounds
- Sentence-case typography, Medium 500 authority, tight display tracking
- One calibrated matte vermilion seal accent (#e04832 / #d9432e) — zero gradients
- Pure geometric split-signet mark (2 interlocking clasps + 1 attestation dot)
- Crisp inline SVG path arrows only — zero Unicode arrows or decorative card fluff
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
ASSETS = REPO / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)

DARK = {
    "bg": "#0b0e12",
    "surface": "#11151b",
    "ink": "#f0f0ee",
    "muted": "#9ea5b0",
    "subtle": "#68707c",
    "line": "rgba(240,240,238,0.12)",
    "line_soft": "rgba(240,240,238,0.06)",
    "line_strong": "rgba(240,240,238,0.22)",
    "seal": "#e04832",
    "ok": "#38b874",
}

LIGHT = {
    "bg": "#f5f4f0",
    "surface": "#eceae3",
    "ink": "#111317",
    "muted": "#555c68",
    "subtle": "#7c838f",
    "line": "rgba(17,19,23,0.12)",
    "line_soft": "rgba(17,19,23,0.06)",
    "line_strong": "rgba(17,19,23,0.22)",
    "seal": "#d9432e",
    "ok": "#1e8f53",
}

SANS = "-apple-system, BlinkMacSystemFont, 'Inter', 'SF Pro Display', 'Helvetica Neue', Arial, sans-serif"
MONO = "'SF Mono', ui-monospace, 'JetBrains Mono', Menlo, Consolas, monospace"


def signet_mark_group(
    *,
    ink: str,
    seal: str,
    stroke_width: float = 6.5,
    dot_r: float = 4.3,
    transform: str = "",
) -> str:
    """Return the exact 64x64 interlocking split-signet mark (3 primitives, zero gradients)."""
    tr = f' transform="{transform}"' if transform else ""
    return (
        f'<g{tr}>\n'
        f'  <path d="M 47 13 H 23 A 10 10 0 0 0 13 23 V 31.5 A 4 4 0 0 0 17 35.5 H 23.5" '
        f'fill="none" stroke="{ink}" stroke-width="{stroke_width}" stroke-linecap="butt" stroke-linejoin="round"/>\n'
        f'  <path d="M 17 51 H 41 A 10 10 0 0 0 51 41 V 32.5 A 4 4 0 0 0 47 28.5 H 40.5" '
        f'fill="none" stroke="{ink}" stroke-width="{stroke_width}" stroke-linecap="butt" stroke-linejoin="round"/>\n'
        f'  <circle cx="32" cy="32" r="{dot_r}" fill="{seal}"/>\n'
        f'</g>'
    )


def write_logo_mark() -> None:
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" role="img" aria-label="Agent Signet">
  <rect width="128" height="128" rx="28" fill="{DARK['bg']}"/>
  <rect x="0.75" y="0.75" width="126.5" height="126.5" rx="27.25" fill="none" stroke="{DARK['line']}" stroke-width="1.5"/>
  {signet_mark_group(ink=DARK['ink'], seal=DARK['seal'], stroke_width=6.2, dot_r=4.2, transform='translate(16 16) scale(1.5)')}
</svg>
"""
    (ASSETS / "logo-mark.svg").write_text(svg, encoding="utf-8")


def write_favicon() -> None:
    # Bolder stroke for 16px-32px legibility
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="Agent Signet">
  <rect width="64" height="64" rx="14" fill="{DARK['bg']}"/>
  {signet_mark_group(ink=DARK['ink'], seal=DARK['seal'], stroke_width=7.4, dot_r=4.8, transform='translate(3.2 3.2) scale(0.9)')}
</svg>
"""
    (ASSETS / "favicon.svg").write_text(svg, encoding="utf-8")


def write_lockup(theme: dict[str, str], filename: str) -> None:
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 64" width="320" height="64" role="img" aria-label="Agent Signet">
  {signet_mark_group(ink=theme['ink'], seal=theme['seal'], stroke_width=6.5, dot_r=4.3, transform='translate(4 4) scale(0.875)')}
  <text x="72" y="42.5" fill="{theme['ink']}" font-family="{SANS}" font-size="31" font-weight="500" letter-spacing="-1.15">Agent Signet</text>
</svg>
"""
    (ASSETS / filename).write_text(svg, encoding="utf-8")


def write_hero(theme: dict[str, str], filename: str) -> None:
    bg = theme["bg"]
    ink = theme["ink"]
    muted = theme["muted"]
    subtle = theme["subtle"]
    line = theme["line"]
    line_soft = theme["line_soft"]
    seal = theme["seal"]

    # Right-side focal mark center (generous clearance above y=322 hairline)
    cx, cy = 968, 162
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 420" width="1200" height="420" role="img" aria-label="Agent Signet — Secretless account vault and alignment judge for AI agents">
  <rect width="1200" height="420" rx="16" fill="{bg}"/>
  <rect x="0.5" y="0.5" width="1199" height="419" rx="15.5" fill="none" stroke="{line}" stroke-width="1"/>

  <!-- Subtle architectural registration guides behind the mark -->
  <g fill="none" stroke="{line_soft}" stroke-width="1">
    <circle cx="{cx}" cy="{cy}" r="102"/>
    <circle cx="{cx}" cy="{cy}" r="128"/>
    <line x1="{cx}" y1="{cy - 138}" x2="{cx}" y2="{cy - 128}"/>
    <line x1="{cx}" y1="{cy + 128}" x2="{cx}" y2="{cy + 138}"/>
    <line x1="{cx - 138}" y1="{cy}" x2="{cx - 128}" y2="{cy}"/>
    <line x1="{cx + 128}" y1="{cy}" x2="{cx + 138}" y2="{cy}"/>
  </g>

  <!-- Sculptural split-signet focal mark -->
  {signet_mark_group(ink=ink, seal=seal, stroke_width=5.8, dot_r=4.1, transform=f'translate({cx - 84} {cy - 84}) scale(2.625)')}

  <!-- Left asymmetric editorial column -->
  <text x="64" y="78" fill="{subtle}" font-family="{MONO}" font-size="12.5" font-weight="500" letter-spacing="0.4">01 / Secretless agent security</text>
  <text x="64" y="156" fill="{ink}" font-family="{SANS}" font-size="60" font-weight="500" letter-spacing="-2.4">Agent Signet</text>
  <text x="64" y="206" fill="{muted}" font-family="{SANS}" font-size="20" font-weight="400" letter-spacing="-0.2">Encrypted account vault and alignment judge</text>
  <text x="64" y="236" fill="{muted}" font-family="{SANS}" font-size="20" font-weight="400" letter-spacing="-0.2">for autonomous AI agents.</text>

  <!-- Single-owner bottom hairline ledger (zero boxed KPI fluff) -->
  <line x1="64" y1="322" x2="1136" y2="322" stroke="{line}" stroke-width="1"/>

  <g font-family="{SANS}">
    <text x="64" y="362" fill="{seal}" font-family="{MONO}" font-size="12" font-weight="500">01</text>
    <text x="90" y="362" fill="{ink}" font-size="14.5" font-weight="500" letter-spacing="-0.15">Zero credentials in sandboxes</text>
    <text x="90" y="384" fill="{subtle}" font-size="13" font-weight="400">Encrypted SQLite vault + binary account RBAC</text>

    <line x1="418" y1="342" x2="418" y2="390" stroke="{line}" stroke-width="1"/>
    <text x="442" y="362" fill="{subtle}" font-family="{MONO}" font-size="12" font-weight="500">02</text>
    <text x="468" y="362" fill="{ink}" font-size="14.5" font-weight="500" letter-spacing="-0.15">30s single-use leases</text>
    <text x="468" y="384" fill="{subtle}" font-size="13" font-weight="400">Every write judged against verified user intent</text>

    <line x1="790" y1="342" x2="790" y2="390" stroke="{line}" stroke-width="1"/>
    <text x="814" y="362" fill="{subtle}" font-family="{MONO}" font-size="12" font-weight="500">03</text>
    <text x="840" y="362" fill="{ink}" font-size="14.5" font-weight="500" letter-spacing="-0.15">Multimodal browser judge</text>
    <text x="840" y="384" fill="{subtle}" font-size="13" font-weight="400">Crosshair + 2.5x crop bound to capture SHA-256</text>
  </g>
</svg>
"""
    (ASSETS / filename).write_text(svg, encoding="utf-8")


def write_architecture() -> None:
    d = DARK
    # Crisp inline SVG arrow helper (no Unicode arrows anywhere)
    def h_arrow(x1: int, y: int, x2: int, color: str = "#8a929e") -> str:
        return (
            f'<line x1="{x1}" y1="{y}" x2="{x2 - 2}" y2="{y}" stroke="{color}" stroke-width="1.25"/>'
            f'<path d="M {x2 - 7} {y - 4.5} L {x2} {y} L {x2 - 7} {y + 4.5}" fill="none" stroke="{color}" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>'
        )

    def v_arrow(x: int, y1: int, y2: int, color: str = "#8a929e") -> str:
        return (
            f'<line x1="{x}" y1="{y1}" x2="{x}" y2="{y2 - 2}" stroke="{color}" stroke-width="1.25"/>'
            f'<path d="M {x - 4.5} {y2 - 7} L {x} {y2} L {x + 4.5} {y2 - 7}" fill="none" stroke="{color}" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>'
        )

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1120 650" width="1120" height="650" role="img" aria-label="Agent Signet two-tier security architecture">
  <rect width="1120" height="650" rx="16" fill="{d['bg']}"/>
  <rect x="0.5" y="0.5" width="1119" height="649" rx="15.5" fill="none" stroke="{d['line']}" stroke-width="1"/>

  <!-- Header -->
  <text x="48" y="54" fill="{d['subtle']}" font-family="{MONO}" font-size="12" font-weight="500">01 / Architecture</text>
  <text x="48" y="88" fill="{d['ink']}" font-family="{SANS}" font-size="28" font-weight="500" letter-spacing="-0.8">Two tiers, one alignment judge, zero credentials in any sandbox.</text>

  <!-- Main horizontal rule -->
  <line x1="48" y1="114" x2="1072" y2="114" stroke="{d['line']}" stroke-width="1"/>

  <!-- Column headers -->
  <text x="48" y="142" fill="{d['subtle']}" font-family="{MONO}" font-size="11.5" font-weight="500">01 / Agent harnesses</text>
  <text x="368" y="142" fill="{d['subtle']}" font-family="{MONO}" font-size="11.5" font-weight="500">02 / Local gate &amp; Code Mode</text>
  <text x="724" y="142" fill="{d['subtle']}" font-family="{MONO}" font-size="11.5" font-weight="500">03 / Signet Hub (localhost or server)</text>

  <!-- Column 1: Interactive + Headless harnesses -->
  <g>
    <rect x="48" y="160" width="260" height="196" rx="8" fill="{d['surface']}" stroke="{d['line']}" stroke-width="1"/>
    <text x="68" y="190" fill="{d['ink']}" font-family="{SANS}" font-size="16" font-weight="500" letter-spacing="-0.25">Interactive harnesses</text>
    <text x="68" y="210" fill="{d['subtle']}" font-family="{SANS}" font-size="12.5">Antigravity, Codex, Claude, T3 Code</text>
    <line x1="68" y1="226" x2="288" y2="226" stroke="{d['line']}" stroke-width="1"/>
    <text x="68" y="250" fill="{d['subtle']}" font-family="{MONO}" font-size="11">Local coding</text>
    <text x="68" y="268" fill="{d['muted']}" font-family="{SANS}" font-size="12.5">Native sandbox + settings.json</text>
    <text x="68" y="298" fill="{d['subtle']}" font-family="{MONO}" font-size="11">Guarded boundaries</text>
    <text x="68" y="316" fill="{d['ink']}" font-family="{MONO}" font-size="12">ssh / browser / signet_*</text>
    <text x="68" y="336" fill="{d['subtle']}" font-family="{SANS}" font-size="12">PreToolUse reads USER_EXPLICIT</text>
  </g>

  <g>
    <rect x="48" y="382" width="260" height="114" rx="8" fill="{d['surface']}" stroke="{d['line']}" stroke-width="1"/>
    <text x="68" y="412" fill="{d['ink']}" font-family="{SANS}" font-size="16" font-weight="500" letter-spacing="-0.25">Headless agents</text>
    <text x="68" y="432" fill="{d['subtle']}" font-family="{SANS}" font-size="12.5">Cron, CI, containers, Hermes</text>
    <line x1="68" y1="448" x2="288" y2="448" stroke="{d['line']}" stroke-width="1"/>
    <text x="68" y="472" fill="{d['muted']}" font-family="{MONO}" font-size="11">0600 tokens / isolated RBAC</text>
  </g>

  <!-- Column 2: Local Guard + Code Mode bridge -->
  <g>
    <rect x="368" y="160" width="292" height="156" rx="8" fill="{d['surface']}" stroke="{d['line']}" stroke-width="1"/>
    <text x="388" y="190" fill="{d['ink']}" font-family="{SANS}" font-size="16" font-weight="500" letter-spacing="-0.25">Local Guard</text>
    <text x="640" y="190" text-anchor="end" fill="{d['subtle']}" font-family="{MONO}" font-size="12">:8788</text>
    <text x="388" y="210" fill="{d['subtle']}" font-family="{MONO}" font-size="11.5">agent-signet guard</text>
    <line x1="388" y1="226" x2="640" y2="226" stroke="{d['line']}" stroke-width="1"/>
    <text x="388" y="248" fill="{d['ink']}" font-family="{SANS}" font-size="12.5" font-weight="500">Stage A fast path + hard rails</text>
    <text x="388" y="266" fill="{d['muted']}" font-family="{SANS}" font-size="12">0ms pass on local dev; blocks secret paths</text>
    <text x="388" y="292" fill="{d['ink']}" font-family="{SANS}" font-size="12.5" font-weight="500">Stage B verbal judge</text>
    <text x="388" y="308" fill="{d['muted']}" font-family="{SANS}" font-size="12">Gates remote SSH + local browser MCP</text>
  </g>

  <g>
    <rect x="368" y="340" width="292" height="116" rx="8" fill="{d['surface']}" stroke="{d['line']}" stroke-width="1"/>
    <text x="388" y="370" fill="{d['ink']}" font-family="{SANS}" font-size="16" font-weight="500" letter-spacing="-0.25">Code Mode bridge</text>
    <text x="388" y="390" fill="{d['subtle']}" font-family="{MONO}" font-size="11.5">adapters/codemode_bridge.py</text>
    <line x1="388" y1="406" x2="640" y2="406" stroke="{d['line']}" stroke-width="1"/>
    <text x="388" y="428" fill="{d['ink']}" font-family="{MONO}" font-size="12">signet_search  /  signet_execute</text>
    <text x="388" y="446" fill="{d['muted']}" font-family="{SANS}" font-size="12">2 tools, &lt;120ms ToC, AST Python sandbox</text>
  </g>

  <!-- Column 3: Signet Hub (focal right column with subtle seal accent) -->
  <g>
    <rect x="724" y="160" width="348" height="336" rx="8" fill="{d['surface']}" stroke="{d['line_strong']}" stroke-width="1"/>
    <circle cx="748" cy="184" r="4" fill="{d['seal']}"/>
    <text x="762" y="190" fill="{d['ink']}" font-family="{SANS}" font-size="17" font-weight="500" letter-spacing="-0.3">Signet Hub</text>
    <text x="1052" y="190" text-anchor="end" fill="{d['subtle']}" font-family="{MONO}" font-size="12">:8787</text>
    <text x="744" y="210" fill="{d['subtle']}" font-family="{MONO}" font-size="11.5">Encrypted SQLite vault + OAuth2 PKCE</text>
    <line x1="744" y1="226" x2="1052" y2="226" stroke="{d['line']}" stroke-width="1"/>

    <text x="744" y="250" fill="{d['ink']}" font-family="{MONO}" font-size="12.5" font-weight="500">/v1/toc</text>
    <text x="856" y="250" fill="{d['muted']}" font-family="{SANS}" font-size="12.5">&lt;1ms account table of contents</text>

    <line x1="744" y1="266" x2="1052" y2="266" stroke="{d['line_soft']}" stroke-width="1"/>
    <text x="744" y="290" fill="{d['ink']}" font-family="{MONO}" font-size="12.5" font-weight="500">/v1/evaluate</text>
    <text x="856" y="290" fill="{d['muted']}" font-family="{SANS}" font-size="12.5">Binary RBAC + Alignment Judge</text>
    <text x="856" y="308" fill="{d['subtle']}" font-family="{SANS}" font-size="12">30s single-use lease, args-bound</text>

    <line x1="744" y1="324" x2="1052" y2="324" stroke="{d['line_soft']}" stroke-width="1"/>
    <text x="744" y="348" fill="{d['ink']}" font-family="{MONO}" font-size="12.5" font-weight="500">/mcp</text>
    <text x="856" y="348" fill="{d['muted']}" font-family="{SANS}" font-size="12.5">Consumes lease, injects secrets</text>
    <text x="856" y="366" fill="{d['subtle']}" font-family="{SANS}" font-size="12">Credentials never leave the Hub</text>

    <line x1="744" y1="382" x2="1052" y2="382" stroke="{d['line_soft']}" stroke-width="1"/>
    <text x="744" y="406" fill="{d['ink']}" font-family="{MONO}" font-size="12.5" font-weight="500">/v1/browser/*</text>
    <text x="856" y="406" fill="{d['muted']}" font-family="{SANS}" font-size="12.5">Crosshair + 2.5x zoom judge</text>
    <text x="856" y="424" fill="{d['subtle']}" font-family="{SANS}" font-size="12">15s lease bound to capture SHA-256</text>

    <line x1="744" y1="440" x2="1052" y2="440" stroke="{d['line']}" stroke-width="1"/>
    <text x="744" y="472" fill="{d['subtle']}" font-family="{MONO}" font-size="11.5">Default escalation</text>
    <text x="1052" y="472" text-anchor="end" fill="{d['ink']}" font-family="{MONO}" font-size="12" font-weight="500">conversational_deny</text>
  </g>

  <!-- Connectors (crisp SVG path arrows) -->
  <!-- Mac -> Local Guard -->
  {h_arrow(308, 236, 368)}
  <!-- Mac -> Code Mode bridge -->
  <path d="M 308 312 H 338 V 396 H 366" fill="none" stroke="#8a929e" stroke-width="1.25"/>
  <path d="M 361 391.5 L 368 396 L 361 400.5" fill="none" stroke="#8a929e" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>
  <!-- Code Mode -> Hub -->
  {h_arrow(660, 396, 724, d['ink'])}
  <text x="692" y="384" text-anchor="middle" fill="{d['subtle']}" font-family="{MONO}" font-size="10.5">HTTP</text>
  <!-- Headless agents -> Hub -->
  <path d="M 308 480 H 722" fill="none" stroke="#8a929e" stroke-width="1.25"/>
  <path d="M 717 475.5 L 724 480 L 717 484.5" fill="none" stroke="#8a929e" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="514" y="472" text-anchor="middle" fill="{d['subtle']}" font-family="{MONO}" font-size="10.5">127.0.0.1:8787 loopback or tunnel</text>

  <!-- Bottom hairline band: Shared Judge Engine + Upstream Accounts -->
  <line x1="48" y1="530" x2="1072" y2="530" stroke="{d['line']}" stroke-width="1"/>

  <text x="48" y="562" fill="{d['ink']}" font-family="{SANS}" font-size="15" font-weight="500" letter-spacing="-0.2">Shared Alignment Judge engine</text>
  <text x="48" y="586" fill="{d['muted']}" font-family="{SANS}" font-size="13">Hot-swappable across agy-cli (warm stateful ACP), codex-cli, claude-cli, ollama, or API keys.</text>
  <text x="48" y="608" fill="{d['subtle']}" font-family="{SANS}" font-size="12.5">Reads verified USER_EXPLICIT messages only; strips tool outputs and webpage content.</text>

  <line x1="704" y1="548" x2="704" y2="616" stroke="{d['line']}" stroke-width="1"/>
  {v_arrow(898, 496, 540, d['seal'])}
  <text x="724" y="562" fill="{d['ink']}" font-family="{SANS}" font-size="15" font-weight="500" letter-spacing="-0.2">Upstream accounts</text>
  <text x="724" y="586" fill="{d['muted']}" font-family="{MONO}" font-size="12">google-gmail / github / freeagent</text>
  <text x="724" y="608" fill="{d['subtle']}" font-family="{MONO}" font-size="12">supabase / netlify / porkbun + 8 more</text>
</svg>
"""
    (ASSETS / "architecture.svg").write_text(svg, encoding="utf-8")


def main() -> None:
    write_logo_mark()
    write_favicon()
    write_lockup(DARK, "logo-dark.svg")
    write_lockup(LIGHT, "logo-light.svg")
    write_hero(DARK, "hero-dark.svg")
    write_hero(LIGHT, "hero-light.svg")
    write_architecture()
    print(f"Generated 7 SVGs in {ASSETS}")


if __name__ == "__main__":
    main()
