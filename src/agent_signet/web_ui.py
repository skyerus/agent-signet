"""Control Plane Web UI for Agent Signet: live Judge switcher, Browser Judge, 1-Click OAuth/Vault Wizard, Escalations, Agents, Audit."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Agent Signet — Control plane</title>
<meta name="theme-color" content="#0b0e12" />
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%230b0e12'/%3E%3Cg transform='translate(3.2 3.2) scale(0.9)'%3E%3Cpath d='M 47 13 H 23 A 10 10 0 0 0 13 23 V 31.5 A 4 4 0 0 0 17 35.5 H 23.5' fill='none' stroke='%23f0f0ee' stroke-width='7.4' stroke-linecap='butt' stroke-linejoin='round'/%3E%3Cpath d='M 17 51 H 41 A 10 10 0 0 0 51 41 V 32.5 A 4 4 0 0 0 47 28.5 H 40.5' fill='none' stroke='%23f0f0ee' stroke-width='7.4' stroke-linecap='butt' stroke-linejoin='round'/%3E%3Ccircle cx='32' cy='32' r='4.8' fill='%23e04832'/%3E%3C/g%3E%3C/svg%3E" />
<style>
  :root {
    --paper: #0b0e12;
    --surface: #11151b;
    --raised: #161b23;
    --ink: #f0f0ee;
    --muted: #9ea5b0;
    --subtle: #68707c;
    --line: rgba(240, 240, 238, 0.12);
    --line-soft: rgba(240, 240, 238, 0.06);
    --line-strong: rgba(240, 240, 238, 0.24);
    --seal: #e04832;
    --seal-ink: #ee6a56;
    --ok: #38b874;
    --warn: #d99330;
    --info: #8fa6d4;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "SF Pro Display", "Helvetica Neue", Arial, sans-serif;
    --mono: "SF Mono", ui-monospace, "JetBrains Mono", Menlo, Consolas, monospace;
    --gutter: clamp(20px, 3vw, 48px);
    --ease: cubic-bezier(0.22, 1, 0.36, 1);
    /* aliases used by dynamic markup */
    --bg: var(--paper);
    --text: var(--ink);
    --accent: var(--ink);
    color-scheme: dark;
  }

  * { box-sizing: border-box; }
  html {
    background: var(--paper);
    scrollbar-gutter: stable;
    scroll-behavior: smooth;
    font-synthesis: none;
    font-kerning: normal;
  }
  body {
    margin: 0;
    background: var(--paper);
    color: var(--ink);
    font: 400 14.5px/1.55 var(--sans);
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
  }
  ::selection { background: var(--ink); color: var(--paper); }
  code {
    font-family: var(--mono);
    font-size: 0.88em;
    color: var(--ink);
  }
  button, input, textarea, select { font: inherit; }
  :focus-visible { outline: 1.5px solid var(--ink); outline-offset: 3px; }

  /* Quiet low-chrome header */
  header {
    position: sticky;
    top: 0;
    z-index: 20;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
    padding: 16px var(--gutter);
    background: rgba(11, 14, 18, 0.84);
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    border-bottom: 1px solid var(--line);
  }
  .header-left, .header-right {
    display: flex;
    align-items: center;
    gap: 18px;
    flex-wrap: wrap;
  }
  .brand {
    display: inline-flex;
    align-items: center;
    gap: 11px;
  }
  .brand-mark { display: block; flex: none; }
  header h1 {
    margin: 0;
    font-size: 16px;
    font-weight: 500;
    letter-spacing: -0.03em;
    color: var(--ink);
    white-space: nowrap;
  }

  /* Quiet status indicators — no loud pill clutter */
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--subtle);
    white-space: nowrap;
  }
  .pill::before {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--subtle);
  }
  .pill.ok { color: var(--muted); }
  .pill.ok::before { background: var(--ok); }
  .pill.quiet { color: var(--subtle); }
  .pill.quiet::before { display: none; }

  /* Layout shell */
  main {
    max-width: 1240px;
    margin: 0 auto;
    padding: 0 var(--gutter) 96px;
  }

  /* Editorial hairline summary ledger (replaces boxed KPI cards) */
  .stats {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    padding: clamp(24px, 3vw, 36px) 0;
    gap: 0;
  }
  .stat {
    padding: 4px 20px 4px 0;
    border-left: 1px solid var(--line);
    padding-left: 20px;
  }
  .stat:first-child {
    border-left: none;
    padding-left: 0;
  }
  .stat .label {
    font-size: 12.5px;
    font-weight: 400;
    color: var(--subtle);
    letter-spacing: -0.005em;
  }
  .stat .val {
    margin-top: 6px;
    font-size: clamp(26px, 2.6vw, 34px);
    font-weight: 500;
    letter-spacing: -0.035em;
    line-height: 1.05;
    font-variant-numeric: tabular-nums;
    color: var(--ink);
  }

  /* Open hairline chapters — single-boundary ownership (border-top only) */
  section {
    border-top: 1px solid var(--line);
    padding: clamp(32px, 4.2vw, 52px) 0;
    display: grid;
    grid-template-columns: minmax(220px, 280px) minmax(0, 1fr);
    gap: clamp(24px, 4vw, 56px);
    align-items: start;
  }
  .sec-head {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .sec-kicker {
    font-family: var(--mono);
    font-size: 11.5px;
    font-weight: 500;
    color: var(--subtle);
    letter-spacing: 0.02em;
  }
  h2 {
    margin: 0;
    font-size: 19px;
    font-weight: 500;
    letter-spacing: -0.03em;
    line-height: 1.2;
    color: var(--ink);
  }
  h2 code {
    display: block;
    margin-top: 6px;
    font-size: 12px;
    font-weight: 400;
    color: var(--muted);
  }
  .sec-desc {
    margin: 2px 0 0;
    font-size: 13px;
    color: var(--subtle);
    max-width: 28ch;
    line-height: 1.5;
  }
  .sec-body { min-width: 0; }
  .sec-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
    margin-bottom: 18px;
  }

  /* Controls & inputs */
  .row {
    display: flex;
    gap: 10px;
    align-items: center;
    flex-wrap: wrap;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 180px;
    flex: 1;
  }
  .field label, .ctrl-label {
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
    letter-spacing: -0.005em;
  }
  input, textarea, select {
    background: var(--surface);
    color: var(--ink);
    border: 1px solid var(--line);
    border-radius: 6px;
    padding: 8px 11px;
    font-size: 13.5px;
    width: 100%;
    transition: border-color 180ms var(--ease), background 180ms var(--ease);
  }
  input::placeholder { color: var(--subtle); }
  input:hover, select:hover, textarea:hover { border-color: var(--line-strong); }
  input:focus, select:focus, textarea:focus {
    outline: none;
    border-color: var(--ink);
    background: var(--raised);
  }
  .inline-input { width: auto; }

  /* Selective capsule buttons — monochrome primary, hairline secondary, vermilion destructive */
  button {
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    border: 1px solid var(--line-strong);
    background: transparent;
    color: var(--ink);
    border-radius: 999px;
    padding: 7px 15px;
    font-size: 13px;
    font-weight: 500;
    letter-spacing: -0.01em;
    transition: border-color 180ms var(--ease), background 180ms var(--ease), color 180ms var(--ease);
  }
  button:hover {
    border-color: var(--ink);
    background: rgba(240, 240, 238, 0.05);
  }
  button.approve, button.primary {
    background: var(--ink);
    border-color: var(--ink);
    color: var(--paper);
  }
  button.approve:hover, button.primary:hover {
    background: #ffffff;
    border-color: #ffffff;
    color: var(--paper);
  }
  button.deny {
    background: transparent;
    border-color: rgba(224, 72, 50, 0.42);
    color: var(--seal-ink);
  }
  button.deny:hover {
    background: var(--seal);
    border-color: var(--seal);
    color: #fff;
  }

  /* Open typographic tabs (no pill soup) */
  .tabs {
    display: inline-flex;
    align-items: center;
    gap: 20px;
    flex-wrap: wrap;
    border-bottom: 1px solid var(--line);
    width: 100%;
    padding-bottom: 2px;
    margin-bottom: 18px;
  }
  button.tab {
    position: relative;
    border: none;
    border-radius: 0;
    background: transparent;
    padding: 6px 0 10px;
    color: var(--subtle);
    font-size: 13px;
    font-weight: 500;
  }
  button.tab:hover {
    background: transparent;
    color: var(--ink);
  }
  button.tab.active {
    color: var(--ink);
  }
  button.tab.active::after {
    content: "";
    position: absolute;
    left: 0;
    right: 0;
    bottom: -3px;
    height: 1.5px;
    background: var(--ink);
  }

  /* Hairline ledger items (replaces heavy bordered card grids) */
  .card {
    border-top: 1px solid var(--line);
    padding: 16px 0;
    background: transparent;
    overflow-wrap: anywhere;
  }
  .card:first-child { border-top: none; padding-top: 0; }
  .card.pending {
    border-top: none;
    border-left: 2px solid var(--seal);
    padding: 16px 18px;
    margin-bottom: 12px;
    background: var(--surface);
    border-radius: 0 6px 6px 0;
  }
  .card.pending pre {
    background: var(--paper);
  }
  .meta {
    font-size: 12.5px;
    color: var(--muted);
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 6px;
    align-items: center;
  }
  .meta strong { color: var(--ink); font-weight: 500; }
  .meta code { overflow-wrap: anywhere; color: var(--muted); }
  pre {
    background: var(--surface);
    padding: 12px 14px;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 12px;
    font-family: var(--mono);
    margin: 10px 0 12px;
    border: 1px solid var(--line);
    color: var(--muted);
  }

  /* Crisp 2-column hairline index for integrations & browser cache */
  .grid2 {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0 32px;
  }
  .grid2 .card {
    border-top: 1px solid var(--line);
    padding: 16px 0;
  }
  .grid2 .card:nth-child(-n+2) {
    border-top: none;
    padding-top: 0;
  }

  /* Form layout */
  .form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 14px 16px;
    margin-bottom: 16px;
  }

  /* Audit table */
  #audit-list { overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th, td {
    text-align: left;
    padding: 10px 12px 10px 0;
    border-bottom: 1px solid var(--line-soft);
    vertical-align: top;
  }
  th {
    color: var(--subtle);
    font-weight: 500;
    font-size: 12px;
    border-bottom: 1px solid var(--line);
    white-space: nowrap;
  }
  tbody tr:hover { background: rgba(240, 240, 238, 0.025); }
  td code { white-space: nowrap; color: var(--ink); }

  /* Quiet typographic status tags */
  .tag {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 500;
    padding: 1px 7px;
    border-radius: 4px;
    border: 1px solid var(--line);
    color: var(--muted);
  }
  .tag.allow, .tag.approved, .tag.auto_approve {
    color: var(--ok);
    border-color: rgba(56, 184, 116, 0.3);
    background: rgba(56, 184, 116, 0.07);
  }
  .tag.deny, .tag.denied {
    color: var(--seal-ink);
    border-color: rgba(224, 72, 50, 0.34);
    background: rgba(224, 72, 50, 0.08);
  }
  .tag.escalate, .tag.pending, .tag.ask {
    color: var(--warn);
    border-color: rgba(217, 147, 48, 0.34);
    background: rgba(217, 147, 48, 0.07);
  }
  .tag.browser {
    color: var(--ink);
    border-color: var(--line-strong);
    background: var(--surface);
  }
  .tag.cap {
    color: var(--muted);
    border-color: var(--line);
    background: transparent;
  }
  .tag.online {
    color: var(--ok);
    border-color: rgba(56, 184, 116, 0.3);
    background: rgba(56, 184, 116, 0.07);
  }
  .tag.offline, .tag.unknown {
    color: var(--muted);
    border-color: var(--line);
    background: transparent;
  }
  .tag.disabled {
    color: var(--seal-ink);
    border-color: rgba(224, 72, 50, 0.34);
    background: rgba(224, 72, 50, 0.08);
  }

  /* Agent network peer cards & access toggles */
  .peer-traits {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 8px 0 6px;
  }
  .peer-access-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 10px;
  }
  .peer-access-label {
    font-size: 12px;
    color: var(--subtle);
    margin-right: 4px;
  }
  button.access-chip {
    border-radius: 5px;
    padding: 3px 9px;
    font-family: var(--mono);
    font-size: 11.5px;
    border: 1px solid var(--line);
    background: var(--surface);
    color: var(--subtle);
  }
  button.access-chip:hover {
    border-color: var(--line-strong);
    color: var(--ink);
  }
  button.access-chip.allowed {
    color: var(--ink);
    border-color: rgba(56, 184, 116, 0.42);
    background: rgba(56, 184, 116, 0.08);
  }
  button.access-chip.allowed::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--ok);
    flex: none;
  }
  .peer-probe-msg {
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--muted);
  }

  .empty { color: var(--subtle); font-size: 13px; }
  .hidden { display: none; }

  /* Agent grants display & inline editor */
  .grant-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 10px 0 4px;
  }
  .grant-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--ink);
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: 5px;
    padding: 3px 8px;
  }
  .grant-chip::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--ok);
    flex: none;
  }
  .grant-note {
    font-size: 12.5px;
    color: var(--muted);
    margin: 5px 0 0;
  }
  .grant-saved {
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--ok);
  }
  .grant-editor {
    margin-top: 14px;
    padding: 16px;
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: 8px;
  }
  .grant-toolbar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 12px;
  }
  .grant-toolbar input {
    flex: 1 1 200px;
    min-width: 0;
    background: var(--paper);
  }
  .grant-count {
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--muted);
    white-space: nowrap;
  }
  .grant-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
    max-height: 360px;
    overflow-y: auto;
    padding-right: 2px;
  }
  .grant-item {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    background: var(--paper);
    border: 1px solid var(--line);
    border-radius: 6px;
    cursor: pointer;
    transition: border-color 160ms var(--ease), background 160ms var(--ease);
  }
  .grant-item:hover {
    border-color: var(--line-strong);
  }
  .grant-item.checked {
    border-color: rgba(56, 184, 116, 0.42);
    background: rgba(56, 184, 116, 0.06);
  }
  .grant-item input[type="checkbox"] {
    width: 15px;
    height: 15px;
    margin: 2px 0 0;
    padding: 0;
    flex: none;
    accent-color: var(--ok);
    cursor: pointer;
  }
  .grant-item-body {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .grant-item-id {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--ink);
    word-break: break-word;
  }
  .grant-item-desc {
    font-size: 12px;
    color: var(--subtle);
    line-height: 1.35;
  }
  .grant-custom {
    margin-top: 12px;
    padding-top: 12px;
    border-top: 1px solid var(--line-soft);
  }
  .grant-custom summary {
    cursor: pointer;
    font-size: 12.5px;
    color: var(--muted);
    user-select: none;
    list-style: none;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .grant-custom summary:hover { color: var(--ink); }
  .grant-custom-form {
    margin-top: 12px;
  }
  .grant-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--line-soft);
  }
  button.subtle {
    padding: 5px 11px;
    font-size: 12px;
    border-color: var(--line);
    color: var(--muted);
  }
  button.subtle:hover {
    color: var(--ink);
    border-color: var(--line-strong);
  }

  footer {
    max-width: 1240px;
    margin: 0 auto;
    padding: 24px var(--gutter) 52px;
    border-top: 1px solid var(--line);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    color: var(--subtle);
    font-size: 12.5px;
  }
  .foot-mark {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    color: var(--muted);
    font-weight: 500;
    letter-spacing: -0.02em;
  }

  @media (max-width: 900px) {
    .stats {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 20px 24px;
    }
    .stat, .stat:first-child {
      border-left: none;
      padding: 0;
    }
    section {
      grid-template-columns: minmax(0, 1fr);
      gap: 20px;
    }
    .sec-desc { max-width: 52ch; }
  }
  @media (max-width: 640px) {
    header { padding: 14px 16px; gap: 10px; }
    .header-left { width: 100%; gap: 8px 14px; }
    .header-right { width: 100%; flex-wrap: nowrap; gap: 8px; }
    .pill { white-space: normal; font-size: 11px; }
    #admin-token { width: auto !important; min-width: 0 !important; flex: 1 1 auto; }
    .form-grid { grid-template-columns: minmax(0, 1fr); }
    .field { min-width: 0; }
    .grid2 { grid-template-columns: minmax(0, 1fr); }
    .grid2 .card:nth-child(2) { border-top: 1px solid var(--line); padding-top: 16px; }
    .grant-grid { grid-template-columns: minmax(0, 1fr); max-height: 300px; }
    .tabs { gap: 14px; }
    button { padding: 7px 13px; font-size: 12.5px; }
  }
</style>
</head>
<body>
<header>
  <div class="header-left">
    <div class="brand">
      <svg class="brand-mark" viewBox="0 0 64 64" width="28" height="28" aria-hidden="true" focusable="false">
        <path d="M 47 13 H 23 A 10 10 0 0 0 13 23 V 31.5 A 4 4 0 0 0 17 35.5 H 23.5" fill="none" stroke="#f0f0ee" stroke-width="6.6" stroke-linecap="butt" stroke-linejoin="round"/>
        <path d="M 17 51 H 41 A 10 10 0 0 0 51 41 V 32.5 A 4 4 0 0 0 47 28.5 H 40.5" fill="none" stroke="#f0f0ee" stroke-width="6.6" stroke-linecap="butt" stroke-linejoin="round"/>
        <circle cx="32" cy="32" r="4.4" fill="#e04832"/>
      </svg>
      <h1>Agent Signet</h1>
    </div>
    <span id="status-pill" class="pill">Disconnected</span>
    <span id="vision-pill" class="pill hidden">Vision crosshair</span>
  </div>
  <div class="header-right">
    <input id="admin-token" class="inline-input" type="password" placeholder="Admin token" style="width: 220px;" />
    <button class="primary" onclick="saveToken()">Connect</button>
  </div>
</header>

<main>
  <div class="stats" aria-label="Vault overview">
    <div class="stat"><div class="label">Vault accounts</div><div class="val" id="stat-accounts">—</div></div>
    <div class="stat"><div class="label">Active upstreams</div><div class="val" id="stat-upstreams">—</div></div>
    <div class="stat"><div class="label">Network peers</div><div class="val" id="stat-peers">—</div></div>
    <div class="stat"><div class="label">Scoped agents</div><div class="val" id="stat-agents">—</div></div>
    <div class="stat"><div class="label">Pending approvals</div><div class="val" id="stat-escalations">—</div></div>
    <div class="stat"><div class="label">Browser grounding</div><div class="val" id="stat-browser">—</div></div>
  </div>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">01 / Alignment judge</span>
      <h2>Hot-swappable judge</h2>
      <p class="sec-desc">Switch subscription-native harness or model live with zero restart.</p>
      <span id="judge-msg" class="empty"></span>
    </div>
    <div class="sec-body">
      <div class="form-grid" style="margin-bottom:14px;">
        <div class="field">
          <label for="judge-provider">Harness or provider</label>
          <select id="judge-provider" onchange="onProviderChange()"></select>
        </div>
        <div class="field">
          <label for="judge-model">Model</label>
          <input id="judge-model" list="judge-model-suggestions" placeholder="Default model" />
          <datalist id="judge-model-suggestions"></datalist>
        </div>
      </div>
      <div class="row">
        <button class="approve" onclick="saveJudge()">Switch Judge</button>
        <button onclick="testJudge()">Test Alignment</button>
        <button onclick="testBrowserJudge()">Test Browser Judge</button>
      </div>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">02 / Escalations</span>
      <h2>Pending human escalations</h2>
      <p class="sec-desc">Opt-in held calls from headless or cron agents awaiting approval.</p>
      <div style="margin-top:6px;"><button onclick="refreshAll()">Refresh</button></div>
    </div>
    <div class="sec-body">
      <div id="escalations-list" class="empty">Enter admin token to view live escalations.</div>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">03 / Browser cache</span>
      <h2>Browser grounding</h2>
      <p class="sec-desc">Trusted runtime snapshots and captures held for 90 seconds.</p>
      <span id="browser-status" class="empty"></span>
    </div>
    <div class="sec-body">
      <div id="browser-obs-list" class="empty">No active browser snapshots or captures cached (90s ephemeral TTL).</div>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">04 / Vault onboarding</span>
      <h2>Connect New Account to Encrypted Vault</h2>
      <p class="sec-desc">Sign in once with OAuth2 PKCE or encrypt a static token at rest.</p>
    </div>
    <div class="sec-body">
      <div class="tabs">
        <button id="mode-oauth" class="tab active" onclick="setConnectMode('oauth')">1-Click OAuth2</button>
        <button id="mode-token" class="tab" onclick="setConnectMode('token')">API Key / PAT / Secret</button>
      </div>

      <div id="connect-oauth">
        <div class="form-grid">
          <div class="field">
            <label>Preset provider</label>
            <select id="oa-preset" onchange="applyOAuthPreset()">
              <option value="google-workspace">Google Workspace — All Products (Drive, Docs, Sheets, Calendar, Tasks)</option>
              <option value="google-drive">Google Drive (OAuth2)</option>
              <option value="google-calendar">Google Calendar (OAuth2)</option>
              <option value="google-colab">Google Colab (OAuth2 — Official Colab MCP)</option>
              <option value="google-gmail">Google Gmail (OAuth2)</option>
              <option value="github">GitHub (OAuth2)</option>
              <option value="freeagent">FreeAgent (OAuth2)</option>
              <option value="slack">Slack (OAuth2)</option>
              <option value="linear">Linear (OAuth2)</option>
              <option value="custom">Custom OAuth2 Provider</option>
            </select>
          </div>
          <div class="field"><label>Integration ID</label><input id="oa-integ" value="google-workspace" /></div>
          <div class="field"><label>Instance slug</label><input id="oa-inst" placeholder="personal / work" value="work" /></div>
          <div class="field"><label>Label</label><input id="oa-label" placeholder="Work Gmail" /></div>
        </div>
        <div class="form-grid">
          <div class="field"><label>Authorize URL</label><input id="oa-auth-url" /></div>
          <div class="field"><label>Token URL</label><input id="oa-tok-url" /></div>
          <div class="field"><label>Scopes</label><input id="oa-scopes" /></div>
          <div class="field"><label>Token auth style</label>
            <select id="oa-style"><option value="post">Form POST</option><option value="basic">HTTP Basic</option></select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field"><label>OAuth Client ID</label><input id="oa-client-id" placeholder="Client ID" /></div>
          <div class="field"><label>OAuth Client Secret (optional for PKCE)</label><input id="oa-client-secret" type="password" placeholder="Client Secret" /></div>
          <div class="field"><label>Redirect URI (register in provider app)</label><input id="oa-redirect" /></div>
        </div>
        <div class="row">
          <button class="approve" onclick="startOAuthFlow()">Connect in Browser (1-Click OAuth2)</button>
          <span id="oa-msg" class="empty"></span>
        </div>
      </div>

      <div id="connect-token" class="hidden">
        <div class="form-grid">
          <div class="field"><label>Integration ID</label><input id="tk-integ" placeholder="github / supabase / netlify / porkbun" /></div>
          <div class="field"><label>Instance slug</label><input id="tk-inst" placeholder="personal / prod" value="default" /></div>
          <div class="field"><label>Label</label><input id="tk-label" placeholder="Production Account" /></div>
          <div class="field"><label>Auth type</label>
            <select id="tk-auth-type">
              <option value="bearer">Bearer Token / PAT</option>
              <option value="api_key">API Key / Env Secret</option>
            </select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field"><label>Token or secret value (encrypted at rest)</label><input id="tk-secret" type="password" placeholder="ghp_... / sbp_..." /></div>
          <div class="field"><label>Optional MCP HTTP URL</label><input id="tk-url" placeholder="https://..." /></div>
        </div>
        <div class="row">
          <button class="approve" onclick="saveSecretAccount()">Encrypt &amp; Save to Vault</button>
          <span id="tk-msg" class="empty"></span>
        </div>
      </div>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">05 / Agent network</span>
      <h2>Network peers<code>mcp:peer/&lt;id&gt;</code></h2>
      <p class="sec-desc">Machines and agents discoverable by trait via <code>signet_search</code>.</p>
      <div style="margin-top:6px;"><button id="toggle-peer-form-btn" onclick="togglePeerForm()">+ Register peer</button></div>
      <span id="peer-form-msg" class="empty"></span>
    </div>
    <div class="sec-body">
      <div id="peer-register-panel" class="grant-editor hidden" style="margin-top:0;margin-bottom:18px;">
        <div class="form-grid">
          <div class="field"><label for="pr-id">Peer ID</label><input id="pr-id" placeholder="macbook / vps-hermes / gpu-box" /></div>
          <div class="field"><label for="pr-name">Display name</label><input id="pr-name" placeholder="MacBook Pro" /></div>
          <div class="field"><label for="pr-os">Host OS</label>
            <select id="pr-os">
              <option value="">Unspecified</option>
              <option value="macos">macOS</option>
              <option value="linux">Linux</option>
              <option value="windows">Windows</option>
            </select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="pr-traits">Capability traits (comma-separated)</label><input id="pr-traits" placeholder="macos, xcode, ios-sim" /></div>
          <div class="field"><label for="pr-harness">Harness</label><input id="pr-harness" placeholder="t3-code / hermes / antigravity" /></div>
          <div class="field"><label for="pr-transport">Transport</label>
            <select id="pr-transport" onchange="onPeerTransportChange()">
              <option value="peer_rpc">Peer RPC (/rpc bridge)</option>
              <option value="http">Streamable HTTP MCP</option>
              <option value="none">Directory-only (discovery metadata)</option>
            </select>
          </div>
        </div>
        <div id="pr-endpoint-fields" class="form-grid">
          <div class="field"><label for="pr-endpoint">Endpoint URL</label><input id="pr-endpoint" placeholder="http://127.0.0.1:8791/rpc" /></div>
          <div class="field"><label for="pr-health">Health URL (optional)</label><input id="pr-health" placeholder="http://127.0.0.1:8791/health" /></div>
          <div class="field"><label for="pr-token">Bearer token (optional, encrypted)</label><input id="pr-token" type="password" placeholder="Bridge bearer token" /></div>
        </div>
        <div class="form-grid" style="margin-bottom:12px;">
          <div class="field"><label for="pr-desc">Description</label><input id="pr-desc" placeholder="Local Mac for iOS builds, simulators, and Xcode tests" /></div>
          <div class="field"><label for="pr-owner">Owner agent ID (for heartbeats)</label><input id="pr-owner" placeholder="optional agent id" /></div>
          <div class="field"><label for="pr-ttl">Heartbeat TTL (seconds, 0 = static)</label><input id="pr-ttl" type="number" min="0" value="180" /></div>
        </div>
        <div class="row">
          <button class="approve" onclick="savePeer()">Save peer</button>
          <button type="button" onclick="togglePeerForm(false)">Cancel</button>
        </div>
      </div>
      <div id="peers-list" class="empty">No network peers registered yet.</div>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">06 / Access control</span>
      <h2>Scoped agents</h2>
      <p class="sec-desc">Binary per-account grants, protection tiers, and Touch ID policy lock.</p>
      <div class="row" style="margin-top:8px;flex-wrap:wrap;gap:8px;">
        <span id="owner-lock-pill" class="tag cap">Policy lock: checking...</span>
        <button type="button" class="subtle" onclick="enrollOwnerPasskey()">+ Enroll Touch ID Passkey</button>
      </div>
      <div id="owner-lock-msg" class="empty" style="margin-top:6px;"></div>
    </div>
    <div class="sec-body">
      <div id="agents-list" class="empty">—</div>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">07 / Ontology</span>
      <h2>Integrations<code>mcp:&lt;integration&gt;/&lt;instance&gt;:&lt;tool&gt;</code></h2>
      <p class="sec-desc">Built-in and custom manifests registered on this Hub.</p>
    </div>
    <div class="sec-body">
      <div id="integrations-list" class="empty">—</div>
    </div>
  </section>

  <section>
    <div class="sec-head">
      <span class="sec-kicker">08 / Audit ledger</span>
      <h2>Live audit log</h2>
      <p class="sec-desc">Recent evaluations, lease grants, and blocked calls.</p>
    </div>
    <div class="sec-body">
      <div class="tabs">
        <button id="af-all" class="tab active" onclick="setAuditFilter('all')">All</button>
        <button id="af-peer" class="tab" onclick="setAuditFilter('peer')">Peer Network</button>
        <button id="af-browser" class="tab" onclick="setAuditFilter('browser')">Browser Judge</button>
        <button id="af-mcp" class="tab" onclick="setAuditFilter('mcp')">External MCP</button>
        <button id="af-flagged" class="tab" onclick="setAuditFilter('flagged')">Flagged / Blocked</button>
      </div>
      <div id="audit-list" class="empty">—</div>
    </div>
  </section>
</main>

<footer>
  <span class="foot-mark">
    <svg viewBox="0 0 64 64" width="18" height="18" aria-hidden="true" focusable="false">
      <path d="M 47 13 H 23 A 10 10 0 0 0 13 23 V 31.5 A 4 4 0 0 0 17 35.5 H 23.5" fill="none" stroke="currentColor" stroke-width="7" stroke-linecap="butt" stroke-linejoin="round"/>
      <path d="M 17 51 H 41 A 10 10 0 0 0 51 41 V 32.5 A 4 4 0 0 0 47 28.5 H 40.5" fill="none" stroke="currentColor" stroke-width="7" stroke-linecap="butt" stroke-linejoin="round"/>
      <circle cx="32" cy="32" r="4.6" fill="#e04832"/>
    </svg>
    Agent Signet
  </span>
  <span>Self-hosted control plane — credentials stay inside the Vault.</span>
</footer>

<script>
const tokenInput = document.getElementById('admin-token');
tokenInput.value = localStorage.getItem('agent_signet_admin_token') || '';
let providersCache = [];
let auditCache = [];
let agentsCache = [];
let upstreamsCache = [];
let peersCache = [];
let peerProbeMsg = {};
let auditFilter = 'all';
let judgeLoaded = false;
let editingAgentId = null;
let editingDraft = [];
let grantFilterText = '';
let lastSavedAgent = null;
let lastAgentsDigest = '';
let lastPeersDigest = '';

const OAUTH_PRESETS = {
  'google-workspace': {
    integ: 'google-workspace',
    auth: 'https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent',
    token: 'https://oauth2.googleapis.com/token',
    scopes: 'https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/documents https://www.googleapis.com/auth/spreadsheets https://www.googleapis.com/auth/presentations https://www.googleapis.com/auth/calendar https://www.googleapis.com/auth/tasks https://www.googleapis.com/auth/userinfo.email',
    style: 'post',
  },
  'google-drive': {
    integ: 'google-drive',
    auth: 'https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent',
    token: 'https://oauth2.googleapis.com/token',
    scopes: 'https://www.googleapis.com/auth/drive https://www.googleapis.com/auth/userinfo.email',
    style: 'post',
  },
  'google-calendar': {
    integ: 'google-calendar',
    auth: 'https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent',
    token: 'https://oauth2.googleapis.com/token',
    scopes: 'https://www.googleapis.com/auth/calendar https://www.googleapis.com/auth/userinfo.email',
    style: 'post',
  },
  'google-colab': {
    integ: 'google-colab',
    auth: 'https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent',
    token: 'https://oauth2.googleapis.com/token',
    scopes: 'https://www.googleapis.com/auth/colaboratory https://www.googleapis.com/auth/userinfo.email',
    style: 'post',
  },
  'google-gmail': {
    integ: 'google-gmail',
    auth: 'https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent',
    token: 'https://oauth2.googleapis.com/token',
    scopes: 'https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/gmail.settings.basic',
    style: 'post',
  },
  'github': {
    integ: 'github',
    auth: 'https://github.com/login/oauth/authorize',
    token: 'https://github.com/login/oauth/access_token',
    scopes: 'repo read:user',
    style: 'post',
  },
  'freeagent': {
    integ: 'freeagent',
    auth: 'https://api.freeagent.com/v2/approve_app',
    token: 'https://api.freeagent.com/v2/token_endpoint',
    scopes: '',
    style: 'basic',
  },
  'slack': {
    integ: 'slack',
    auth: 'https://slack.com/oauth/v2/authorize',
    token: 'https://slack.com/api/oauth.v2.access',
    scopes: 'channels:read chat:write users:read',
    style: 'post',
  },
  'linear': {
    integ: 'linear',
    auth: 'https://linear.app/oauth/authorize',
    token: 'https://api.linear.app/oauth/token',
    scopes: 'read write',
    style: 'post',
  },
  'custom': { integ: '', auth: '', token: '', scopes: '', style: 'post' },
};

function applyOAuthPreset() {
  const p = OAUTH_PRESETS[document.getElementById('oa-preset').value] || OAUTH_PRESETS.custom;
  if (p.integ) document.getElementById('oa-integ').value = p.integ;
  document.getElementById('oa-auth-url').value = p.auth;
  document.getElementById('oa-tok-url').value = p.token;
  document.getElementById('oa-scopes').value = p.scopes;
  document.getElementById('oa-style').value = p.style;
  document.getElementById('oa-redirect').value = window.location.origin + '/oauth/callback';
}
applyOAuthPreset();

function setConnectMode(mode) {
  document.getElementById('connect-oauth').classList.toggle('hidden', mode !== 'oauth');
  document.getElementById('connect-token').classList.toggle('hidden', mode !== 'token');
  document.getElementById('mode-oauth').classList.toggle('active', mode === 'oauth');
  document.getElementById('mode-token').classList.toggle('active', mode === 'token');
}

function setAuditFilter(mode) {
  auditFilter = mode;
  for (const k of ['all', 'peer', 'browser', 'mcp', 'flagged']) {
    document.getElementById('af-' + k).classList.toggle('active', k === mode);
  }
  renderAudit();
}

function saveToken() {
  localStorage.setItem('agent_signet_admin_token', tokenInput.value.trim());
  judgeLoaded = false;
  refreshAll();
}

function bufToB64Url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}

function b64UrlToBuf(str) {
  const s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function bufToHex(buf) {
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function extractP256PubkeyHex(spkiBuf) {
  const bytes = new Uint8Array(spkiBuf);
  if (bytes.length < 65 || bytes[bytes.length - 65] !== 0x04) {
    throw new Error('Passkey did not return an uncompressed NIST P-256 public key.');
  }
  return bufToHex(bytes.slice(bytes.length - 65));
}

async function signOwnerChallengeWithPasskey(challenge, credentialIds) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('WebAuthn Passkeys are not supported in this browser.');
  }
  if (window.location.hostname === '127.0.0.1') {
    const loc = `http://localhost:${window.location.port || '8787'}${window.location.pathname}`;
    throw new Error(`Open ${loc} (localhost instead of 127.0.0.1) to sign with browser Touch ID Passkeys.`);
  }
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(challenge.payload_to_sign));
  const allowCredentials = (credentialIds || []).filter(Boolean).map(id => ({
    type: 'public-key',
    id: b64UrlToBuf(id),
  }));
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: digest,
      rpId: window.location.hostname,
      allowCredentials,
      userVerification: 'required',
      timeout: 60000,
    },
  });
  if (!assertion || !assertion.response) throw new Error('Touch ID Passkey confirmation was cancelled.');
  return {
    credential_id: bufToB64Url(assertion.rawId),
    authenticator_data_b64: bufToB64Url(assertion.response.authenticatorData),
    client_data_json_b64: bufToB64Url(assertion.response.clientDataJSON),
    signature_hex: bufToHex(assertion.response.signature),
  };
}

let ownerKeysState = { owner_policy_lock_active: false, passkey_credential_ids: [], keys: [] };

async function enrollOwnerPasskey() {
  const msgEl = document.getElementById('owner-lock-msg');
  if (!window.PublicKeyCredential || !navigator.credentials) {
    msgEl.textContent = 'WebAuthn Passkeys are unavailable in this browser.';
    return;
  }
  if (window.location.hostname === '127.0.0.1') {
    const loc = `http://localhost:${window.location.port || '8787'}${window.location.pathname}`;
    msgEl.innerHTML = `Browser Passkeys require <code>localhost</code>: <a href="${escHtml(loc)}">Switch to ${escHtml(loc)}</a>`;
    return;
  }
  msgEl.textContent = 'Waiting for Touch ID Passkey enrollment...';
  try {
    const randUser = crypto.getRandomValues(new Uint8Array(16));
    const randChallenge = crypto.getRandomValues(new Uint8Array(32));
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: 'Agent Signet Hub', id: window.location.hostname },
        user: { id: randUser, name: 'owner@agent-signet', displayName: 'Agent Signet Owner' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'discouraged',
          requireResidentKey: false,
        },
        challenge: randChallenge,
        timeout: 60000,
      },
    });
    if (!cred || !cred.response || typeof cred.response.getPublicKey !== 'function') {
      throw new Error('Browser did not return a P-256 public key.');
    }
    const spki = cred.response.getPublicKey();
    if (!spki) throw new Error('Empty SPKI public key from authenticator.');
    const pubkey_hex = extractP256PubkeyHex(spki);
    const credential_id = bufToB64Url(cred.rawId);
    const res = await api('/admin/api/owner-keys', {
      method: 'POST',
      body: JSON.stringify({
        pubkey_hex,
        credential_id,
        key_type: 'webauthn_passkey',
        label: `Browser Passkey (${navigator.platform || 'Touch ID'})`,
      }),
    });
    msgEl.textContent = `Enrolled Touch ID Passkey ${res.key.id}. Policy edits now confirm via browser Touch ID.`;
    await refreshAll();
  } catch (err) {
    msgEl.textContent = 'Passkey error: ' + err.message;
  }
}

async function setAgentTier(sel) {
  const id = sel.dataset.agentId;
  const tier = sel.value;
  const msgEl = document.getElementById('owner-lock-msg');
  msgEl.textContent = `Updating protection tier for ${id}...`;
  try {
    await api(`/admin/api/agents/${encodeURIComponent(id)}/assurance-tier`, {
      method: 'POST',
      body: JSON.stringify({ assurance_tier: tier }),
    });
    msgEl.textContent = `Set ${id} protection tier to ${tier}.`;
    lastAgentsDigest = '';
    await refreshAll();
  } catch (err) {
    msgEl.textContent = 'Error: ' + err.message;
    await refreshAll();
  }
}

async function sealAgentPolicy(btn) {
  const id = btn.dataset.agentId;
  const msgEl = document.getElementById('owner-lock-msg');
  msgEl.textContent = `Sealing policy for ${id} with Touch ID...`;
  try {
    await api(`/admin/api/agents/${encodeURIComponent(id)}/seal-policy`, {
      method: 'POST',
      body: '{}',
    });
    msgEl.textContent = `Cryptographically sealed policy for ${id}.`;
    lastAgentsDigest = '';
    await refreshAll();
  } catch (err) {
    msgEl.textContent = 'Error: ' + err.message;
  }
}

async function api(path, opts = {}) {
  const token = (tokenInput.value || '').trim();
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  if (token) headers['Authorization'] = 'Bearer ' + token;
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 428) {
    const body = await res.json();
    if (body && body.decision === 'owner_touchid_required' && body.challenge) {
      const credIds = body.passkey_credential_ids || ownerKeysState.passkey_credential_ids || [];
      if (!credIds.length) {
        throw new Error('Owner Policy Lock requires Touch ID — enroll a Browser Passkey at http://localhost:8787 or use `agent-signet admin-policy` in terminal.');
      }
      const webauthn = await signOwnerChallengeWithPasskey(body.challenge, credIds);
      const parsedBody = opts.body ? JSON.parse(opts.body) : {};
      const retryBody = Object.assign({}, parsedBody, {
        owner_challenge_id: body.challenge.challenge_id,
        owner_webauthn: webauthn,
      });
      const retryRes = await fetch(path, Object.assign({}, opts, { headers, body: JSON.stringify(retryBody) }));
      if (!retryRes.ok) throw new Error(retryRes.status + ' ' + await retryRes.text());
      return retryRes.json();
    }
    throw new Error('428 ' + JSON.stringify(body));
  }
  if (!res.ok) throw new Error(res.status + ' ' + await res.text());
  return res.json();
}

function escHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function onProviderChange() {
  const pid = document.getElementById('judge-provider').value;
  const p = providersCache.find(x => x.id === pid);
  const dl = document.getElementById('judge-model-suggestions');
  dl.innerHTML = (p?.suggested_models || []).map(m => `<option value="${escHtml(m)}"></option>`).join('');
  if (p) document.getElementById('judge-model').value = p.default_model || '';
}

async function saveJudge() {
  const provider = document.getElementById('judge-provider').value;
  const model = document.getElementById('judge-model').value.trim();
  const msg = document.getElementById('judge-msg');
  msg.textContent = 'Saving...';
  try {
    const res = await api('/admin/api/judge', { method: 'POST', body: JSON.stringify({ provider, model }) });
    msg.textContent = `Switched to ${res.judge.provider} (${res.judge.model || 'default'})`;
    await refreshAll();
  } catch (err) {
    msg.textContent = 'Error: ' + err.message;
  }
}

async function testJudge() {
  const msg = document.getElementById('judge-msg');
  msg.textContent = 'Testing alignment judge...';
  try {
    const res = await api('/admin/api/judge/test', { method: 'POST', body: '{}' });
    msg.textContent = `Alignment test: ${res.verdict.decision} in ${res.latency_ms}ms — ${res.verdict.plain_english_reason}`;
  } catch (err) {
    msg.textContent = 'Test failed: ' + err.message;
  }
}

async function testBrowserJudge() {
  const msg = document.getElementById('judge-msg');
  msg.textContent = 'Testing browser judge (Delete repository click)...';
  try {
    const res = await api('/admin/api/browser/test', { method: 'POST', body: '{}' });
    msg.textContent = `Browser test: ${res.result.decision} in ${res.latency_ms}ms — ${res.result.reason}`;
    await refreshAll();
  } catch (err) {
    msg.textContent = 'Browser test failed: ' + err.message;
  }
}

async function startOAuthFlow() {
  const msg = document.getElementById('oa-msg');
  msg.textContent = 'Preparing OAuth2 PKCE flow...';
  try {
    const payload = {
      integration_id: document.getElementById('oa-integ').value.trim(),
      instance_id: document.getElementById('oa-inst').value.trim() || 'default',
      label: document.getElementById('oa-label').value.trim(),
      authorize_url: document.getElementById('oa-auth-url').value.trim(),
      token_url: document.getElementById('oa-tok-url').value.trim(),
      scopes: document.getElementById('oa-scopes').value.trim(),
      token_auth_style: document.getElementById('oa-style').value,
      client_id: document.getElementById('oa-client-id').value.trim(),
      client_secret: document.getElementById('oa-client-secret').value.trim(),
      redirect_uri: document.getElementById('oa-redirect').value.trim(),
    };
    const res = await api('/admin/api/oauth/start', { method: 'POST', body: JSON.stringify(payload) });
    window.open(res.authorize_url, 'signet_oauth', 'width=640,height=760');
    msg.textContent = `Opened browser consent for ${res.account_id}. Complete login in the popup.`;
  } catch (err) {
    msg.textContent = 'Error: ' + err.message;
  }
}

async function saveSecretAccount() {
  const msg = document.getElementById('tk-msg');
  msg.textContent = 'Encrypting into Vault...';
  try {
    const integ = document.getElementById('tk-integ').value.trim();
    const inst = document.getElementById('tk-inst').value.trim() || 'default';
    const label = document.getElementById('tk-label').value.trim() || `${integ}/${inst}`;
    const authType = document.getElementById('tk-auth-type').value;
    const secretVal = document.getElementById('tk-secret').value.trim();
    const mcpUrl = document.getElementById('tk-url').value.trim();
    if (!integ || !secretVal) throw new Error('Integration ID and secret value are required.');
    const acctId = `${integ}-${inst}`;
    const secrets = authType === 'bearer' ? { token: secretVal, access_token: secretVal } : { api_key: secretVal };
    await api('/admin/api/accounts', {
      method: 'POST',
      body: JSON.stringify({ id: acctId, provider: integ, label, auth_type: authType, secrets }),
    });
    const upBody = { integration_id: integ, instance_id: inst, account_id: acctId, description: label };
    if (mcpUrl) upBody.config = { url: mcpUrl };
    await api('/admin/api/upstreams', { method: 'POST', body: JSON.stringify(upBody) });
    document.getElementById('tk-secret').value = '';
    msg.textContent = `Encrypted '${acctId}' into Vault and wired mcp:${integ}/${inst}.`;
    await refreshAll();
  } catch (err) {
    msg.textContent = 'Error: ' + err.message;
  }
}

window.addEventListener('message', (ev) => {
  if (ev.data && ev.data.type === 'signet-oauth-complete') {
    document.getElementById('oa-msg').textContent = ev.data.ok
      ? 'OAuth connected and encrypted into Vault.'
      : 'OAuth flow did not complete.';
    refreshAll();
  }
});

async function resolveEsc(id, approve) {
  await api(`/admin/api/escalations/${encodeURIComponent(id)}/${approve ? 'approve' : 'deny'}`, { method: 'POST', body: '{}' });
  await refreshAll();
}

async function revokeAgent(btn) {
  const id = typeof btn === 'string' ? btn : btn.dataset.agentId;
  if (!confirm(`Revoke agent "${id}"? Its token will stop working immediately.`)) return;
  await api(`/admin/api/agents/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: '{}' });
  if (editingAgentId === id) closeGrantEditor();
  await refreshAll();
}

function grantKey(g) {
  if (g.integration) return `${g.integration}/${g.instance || '*'}`;
  return String(g.upstream || '*');
}

function findGrantIndex(list, integration, instance) {
  const exact = `${integration}/${instance}`;
  return list.findIndex(g =>
    (g.integration === integration && (g.instance || '*') === instance) ||
    (!g.integration && g.upstream === exact)
  );
}

function openGrantEditor(btn) {
  const id = btn.dataset.agentId;
  const agent = agentsCache.find(a => a.id === id);
  if (!agent) return;
  editingAgentId = id;
  editingDraft = JSON.parse(JSON.stringify(agent.grants || []));
  grantFilterText = '';
  renderAgents();
  const filterEl = document.getElementById('grant-filter-input');
  if (filterEl) filterEl.focus();
}

function closeGrantEditor() {
  editingAgentId = null;
  editingDraft = [];
  grantFilterText = '';
  renderAgents();
}

function onGrantFilter(el) {
  grantFilterText = (el.value || '').trim().toLowerCase();
  renderGrantEditorGrid();
}

function onGrantToggle(cb) {
  const integ = cb.dataset.integ;
  const inst = cb.dataset.inst;
  const idx = findGrantIndex(editingDraft, integ, inst);
  if (cb.checked && idx === -1) {
    editingDraft.push({ integration: integ, instance: inst });
  } else if (!cb.checked && idx !== -1) {
    editingDraft.splice(idx, 1);
  }
  const label = cb.closest('.grant-item');
  if (label) label.classList.toggle('checked', cb.checked);
  updateGrantCount();
}

function onCustomGrantToggle(cb) {
  const key = cb.dataset.grantKey;
  if (!cb.checked) {
    editingDraft = editingDraft.filter(g => grantKey(g) !== key);
    renderGrantEditorGrid();
  }
}

function selectVisibleGrants(enable) {
  const visible = upstreamsCache.filter(u => matchesGrantFilter(u.id, u.description || ''));
  for (const u of visible) {
    const idx = findGrantIndex(editingDraft, u.integration_id, u.instance_id);
    if (enable && idx === -1) {
      editingDraft.push({ integration: u.integration_id, instance: u.instance_id });
    } else if (!enable && idx !== -1) {
      editingDraft.splice(idx, 1);
    }
  }
  renderGrantEditorGrid();
}

function addCustomGrant() {
  const integEl = document.getElementById('gc-integ');
  const instEl = document.getElementById('gc-inst');
  const hardEl = document.getElementById('gc-hard');
  const policyEl = document.getElementById('gc-policy');
  const msg = document.getElementById('grant-msg');
  const integ = (integEl?.value || '').trim();
  const inst = (instEl?.value || '').trim() || '*';
  if (!integ) {
    if (msg) msg.textContent = 'Integration ID is required (e.g. sentry or *).';
    return;
  }
  const grant = { integration: integ, instance: inst };
  const hardList = (hardEl?.value || '').split(',').map(s => s.trim()).filter(Boolean);
  if (hardList.length) grant.hard_confirm = hardList;
  const policyText = (policyEl?.value || '').trim();
  if (policyText) grant.plain_english = policyText;

  const key = grantKey(grant);
  const existingIdx = editingDraft.findIndex(g => grantKey(g) === key);
  if (existingIdx !== -1) editingDraft[existingIdx] = grant;
  else editingDraft.push(grant);

  if (integEl) integEl.value = '';
  if (instEl) instEl.value = '*';
  if (hardEl) hardEl.value = '';
  if (policyEl) policyEl.value = '';
  if (msg) msg.textContent = `Added mcp:${key} to draft.`;
  renderGrantEditorGrid();
}

async function saveAgentGrants(btn) {
  const id = btn.dataset.agentId;
  const msg = document.getElementById('grant-msg');
  if (msg) msg.textContent = 'Saving...';
  btn.disabled = true;
  try {
    const res = await api(`/admin/api/agents/${encodeURIComponent(id)}/grants`, {
      method: 'POST',
      body: JSON.stringify({ grants: editingDraft }),
    });
    const count = (res.agent?.grants || []).length;
    if (res.agent) {
      const idx = agentsCache.findIndex(a => a.id === id);
      if (idx !== -1) agentsCache[idx] = res.agent;
    }
    lastSavedAgent = { id, count, at: Date.now() };
    editingAgentId = null;
    editingDraft = [];
    grantFilterText = '';
    lastAgentsDigest = '';
    renderAgents();
    refreshAll();
  } catch (err) {
    btn.disabled = false;
    if (msg) msg.textContent = 'Error: ' + err.message;
  }
}

function matchesGrantFilter(idText, descText) {
  if (!grantFilterText) return true;
  const hay = (idText + ' ' + descText).toLowerCase();
  return hay.includes(grantFilterText);
}

function updateGrantCount() {
  const el = document.getElementById('grant-count');
  if (el) el.textContent = `${editingDraft.length} selected / ${upstreamsCache.length} upstreams`;
}

function renderGrantEditorGrid() {
  const grid = document.getElementById('grant-editor-grid');
  if (!grid) return;
  const upstreamIds = new Set(upstreamsCache.map(u => `${u.integration_id}/${u.instance_id}`));
  const items = [];

  for (const u of upstreamsCache) {
    if (!matchesGrantFilter(u.id, u.description || '')) continue;
    const idx = findGrantIndex(editingDraft, u.integration_id, u.instance_id);
    const checked = idx !== -1;
    const g = checked ? editingDraft[idx] : null;
    const extraTags = [];
    if (g?.hard_confirm?.length) extraTags.push(`<span class="tag escalate">hard_confirm: ${escHtml(g.hard_confirm.join(', '))}</span>`);
    if (g?.plain_english) extraTags.push(`<span class="tag cap">custom policy</span>`);
    items.push(`
      <label class="grant-item${checked ? ' checked' : ''}">
        <input type="checkbox" data-integ="${escHtml(u.integration_id)}" data-inst="${escHtml(u.instance_id)}" ${checked ? 'checked' : ''} onchange="onGrantToggle(this)" />
        <span class="grant-item-body">
          <span class="grant-item-id">mcp:${escHtml(u.id)}</span>
          ${u.description ? `<span class="grant-item-desc">${escHtml(u.description)}</span>` : ''}
          ${extraTags.length ? `<span class="row" style="gap:5px;margin-top:3px;">${extraTags.join('')}</span>` : ''}
        </span>
      </label>
    `);
  }

  for (const g of editingDraft) {
    const key = grantKey(g);
    if (upstreamIds.has(key)) continue;
    if (!matchesGrantFilter(key, g.plain_english || 'custom wildcard')) continue;
    const extraTags = ['<span class="tag cap">custom / wildcard</span>'];
    if (g.hard_confirm?.length) extraTags.push(`<span class="tag escalate">hard_confirm: ${escHtml(g.hard_confirm.join(', '))}</span>`);
    items.push(`
      <label class="grant-item checked">
        <input type="checkbox" data-grant-key="${escHtml(key)}" checked onchange="onCustomGrantToggle(this)" />
        <span class="grant-item-body">
          <span class="grant-item-id">mcp:${escHtml(key)}</span>
          ${g.plain_english ? `<span class="grant-item-desc">${escHtml(g.plain_english)}</span>` : ''}
          <span class="row" style="gap:5px;margin-top:3px;">${extraTags.join('')}</span>
        </span>
      </label>
    `);
  }

  grid.innerHTML = items.length ? items.join('') : '<div class="empty">No matching upstreams.</div>';
  updateGrantCount();
}

function renderAgents() {
  const agentsEl = document.getElementById('agents-list');
  const upDesc = {};
  for (const u of upstreamsCache) upDesc[u.id] = u.description || '';

  agentsEl.innerHTML = agentsCache.length ? agentsCache.map(a => {
    const isEditing = editingAgentId === a.id;
    const savedRecently = lastSavedAgent && lastSavedAgent.id === a.id && (Date.now() - lastSavedAgent.at) < 12000;
    const grants = a.grants || [];
    const customNotes = grants.filter(g => g.plain_english || g.hard_confirm?.length || g.deny?.length || g.allow?.length);

    return `
      <div class="card" data-agent-card="${escHtml(a.id)}">
        <div class="meta">
          <strong>${escHtml(a.id)}</strong>
          <span>${escHtml(a.name)}</span>
          <span class="tag ${a.active ? 'allow' : 'deny'}">${a.active ? 'active' : 'revoked'}</span>
          <span class="tag ${a.assurance_tier === 'isolated' ? 'allow' : (a.assurance_tier === 'standard' ? 'cap' : 'deny')}">tier: ${escHtml(a.assurance_tier || 'isolated')}</span>
          ${a.policy_sig_hex ? '<span class="tag allow">sealed</span>' : ''}
          <span>escalation: <code>${escHtml(a.escalation_mode)}</code></span>
          <span>strict lease: <code>${a.enforce_lease}</code></span>
          <span><code>${grants.length}</code> ${grants.length === 1 ? 'account' : 'accounts'}</span>
          ${savedRecently ? `<span class="grant-saved">Saved (${lastSavedAgent.count})</span>` : ''}
        </div>
        ${!isEditing ? `
          ${grants.length ? `
            <div class="grant-chips">
              ${grants.map(g => {
                const target = grantKey(g);
                const tip = upDesc[target] ? ` title="${escHtml(upDesc[target])}"` : '';
                return `<span class="grant-chip"${tip}>mcp:${escHtml(target)}</span>`;
              }).join('')}
            </div>
          ` : '<div class="empty" style="margin:8px 0 4px;">No Vault accounts granted.</div>'}
          ${customNotes.map(g => {
            const target = grantKey(g);
            const parts = [];
            if (g.hard_confirm?.length) parts.push(`<span class="tag escalate">hard_confirm: ${escHtml(g.hard_confirm.join(', '))}</span>`);
            if (g.deny?.length) parts.push(`<span class="tag deny">deny: ${escHtml(g.deny.join(', '))}</span>`);
            if (g.allow?.length) parts.push(`<span class="tag cap">allow: ${escHtml(g.allow.join(', '))}</span>`);
            if (g.plain_english) parts.push(escHtml(g.plain_english));
            return `<div class="grant-note"><code>mcp:${escHtml(target)}</code> ${parts.join(' ')}</div>`;
          }).join('')}
          ${a.active ? `
            <div class="row" style="margin-top:12px;flex-wrap:wrap;gap:8px;align-items:center;">
              <button data-agent-id="${escHtml(a.id)}" onclick="openGrantEditor(this)">Edit grants</button>
              <select data-agent-id="${escHtml(a.id)}" onchange="setAgentTier(this)" aria-label="Protection tier" style="width:auto;padding:5px 8px;font-size:12px;">
                <option value="unverified" ${a.assurance_tier === 'unverified' ? 'selected' : ''}>unverified</option>
                <option value="standard" ${a.assurance_tier === 'standard' ? 'selected' : ''}>standard</option>
                <option value="isolated" ${(a.assurance_tier || 'isolated') === 'isolated' ? 'selected' : ''}>isolated</option>
              </select>
              ${ownerKeysState.owner_policy_lock_active ? `<button class="subtle" data-agent-id="${escHtml(a.id)}" onclick="sealAgentPolicy(this)">${a.policy_sig_hex ? 'Re-seal' : 'Seal policy'}</button>` : ''}
              <button class="deny" data-agent-id="${escHtml(a.id)}" onclick="revokeAgent(this)">Revoke token</button>
            </div>
          ` : ''}
        ` : `
          <div class="grant-editor" id="grant-editor-panel">
            <div class="grant-toolbar">
              <input id="grant-filter-input" type="search" placeholder="Filter accounts (e.g. sentry, github, supabase)..." value="${escHtml(grantFilterText)}" oninput="onGrantFilter(this)" />
              <span id="grant-count" class="grant-count"></span>
              <button type="button" class="subtle" onclick="selectVisibleGrants(true)">Select all</button>
              <button type="button" class="subtle" onclick="selectVisibleGrants(false)">Clear</button>
            </div>
            <div id="grant-editor-grid" class="grant-grid"></div>
            <details class="grant-custom">
              <summary>+ Add custom or wildcard grant</summary>
              <div class="grant-custom-form">
                <div class="form-grid" style="margin-bottom:10px;">
                  <div class="field"><label>Integration ID</label><input id="gc-integ" placeholder="sentry / github / *" /></div>
                  <div class="field"><label>Instance slug</label><input id="gc-inst" placeholder="rack / personal / *" value="*" /></div>
                  <div class="field"><label>Hard-confirm tools (optional)</label><input id="gc-hard" placeholder="delete_*, resolve_issue" /></div>
                  <div class="field"><label>Policy note (optional)</label><input id="gc-policy" placeholder="Custom guidance for Alignment Judge" /></div>
                </div>
                <button type="button" class="subtle" onclick="addCustomGrant()">Add to draft</button>
              </div>
            </details>
            <div class="grant-actions">
              <button class="approve" data-agent-id="${escHtml(a.id)}" onclick="saveAgentGrants(this)">Save grants</button>
              <button type="button" onclick="closeGrantEditor()">Cancel</button>
              <span id="grant-msg" class="empty"></span>
            </div>
          </div>
        `}
      </div>
    `;
  }).join('') : '<div class="empty">No agents configured yet.</div>';

  if (editingAgentId) renderGrantEditorGrid();
}

function togglePeerForm(forceOpen) {
  const panel = document.getElementById('peer-register-panel');
  if (!panel) return;
  const open = typeof forceOpen === 'boolean' ? forceOpen : panel.classList.contains('hidden');
  panel.classList.toggle('hidden', !open);
  if (open) {
    onPeerTransportChange();
    const idEl = document.getElementById('pr-id');
    if (idEl && !idEl.value) idEl.focus();
  }
}

function onPeerTransportChange() {
  const tr = document.getElementById('pr-transport')?.value || 'none';
  const ep = document.getElementById('pr-endpoint-fields');
  if (ep) ep.classList.toggle('hidden', tr === 'none');
}

function editPeer(peerId) {
  const p = peersCache.find(x => x.id === peerId);
  if (!p) return;
  document.getElementById('pr-id').value = p.id || '';
  document.getElementById('pr-name').value = p.name || '';
  document.getElementById('pr-traits').value = (p.traits || []).join(', ');
  document.getElementById('pr-os').value = p.host_os || '';
  document.getElementById('pr-harness').value = p.harness || '';
  document.getElementById('pr-transport').value = p.transport || 'none';
  document.getElementById('pr-ttl').value = String(p.ttl_seconds ?? 180);
  document.getElementById('pr-owner').value = p.owner_agent_id || '';
  document.getElementById('pr-endpoint').value = p.endpoint_url || '';
  document.getElementById('pr-health').value = p.health_url || '';
  document.getElementById('pr-token').value = '';
  document.getElementById('pr-desc').value = p.description || '';
  togglePeerForm(true);
}

async function savePeer() {
  const msg = document.getElementById('peer-form-msg');
  msg.textContent = 'Saving peer...';
  try {
    const id = document.getElementById('pr-id').value.trim().toLowerCase();
    const transport = document.getElementById('pr-transport').value;
    const payload = {
      id,
      name: document.getElementById('pr-name').value.trim() || id,
      traits: document.getElementById('pr-traits').value.split(',').map(s => s.trim()).filter(Boolean),
      host_os: document.getElementById('pr-os').value.trim(),
      harness: document.getElementById('pr-harness').value.trim(),
      transport,
      ttl_seconds: parseInt(document.getElementById('pr-ttl').value || '180', 10) || 0,
      owner_agent_id: document.getElementById('pr-owner').value.trim(),
      description: document.getElementById('pr-desc').value.trim(),
      mark_seen: true,
    };
    if (transport !== 'none') {
      payload.endpoint_url = document.getElementById('pr-endpoint').value.trim();
      payload.health_url = document.getElementById('pr-health').value.trim();
      const tok = document.getElementById('pr-token').value.trim();
      if (tok) payload.auth_token = tok;
    }
    const res = await api('/admin/api/peers', { method: 'POST', body: JSON.stringify(payload) });
    document.getElementById('pr-token').value = '';
    msg.textContent = `Saved ${res.peer.scope}`;
    togglePeerForm(false);
    lastPeersDigest = '';
    await refreshAll();
  } catch (err) {
    msg.textContent = 'Error: ' + err.message;
  }
}

async function probePeer(peerId) {
  peerProbeMsg[peerId] = 'Probing...';
  renderPeers();
  try {
    const res = await api(`/admin/api/peers/${encodeURIComponent(peerId)}/probe`, { method: 'POST', body: '{}' });
    const pr = res.probe || {};
    const parts = [pr.ok ? 'reachable' : 'unreachable', `${pr.latency_ms ?? 0}ms`];
    if (pr.tools_count != null) parts.push(`${pr.tools_count} tools`);
    if (pr.health_error) parts.push(pr.health_error);
    else if (pr.tools_error) parts.push(pr.tools_error);
    peerProbeMsg[peerId] = parts.join(' · ');
    lastPeersDigest = '';
    await refreshAll();
  } catch (err) {
    peerProbeMsg[peerId] = 'Probe error: ' + err.message;
    renderPeers();
  }
}

async function togglePeerEnabled(peerId, enabled) {
  const msg = document.getElementById('peer-form-msg');
  try {
    await api(`/admin/api/peers/${encodeURIComponent(peerId)}/toggle`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    });
    msg.textContent = `${enabled ? 'Enabled' : 'Disabled'} peer/${peerId}`;
    lastPeersDigest = '';
    await refreshAll();
  } catch (err) {
    msg.textContent = 'Error: ' + err.message;
  }
}

async function togglePeerAccess(peerId, agentId, allow) {
  const msg = document.getElementById('peer-form-msg');
  try {
    await api(`/admin/api/peers/${encodeURIComponent(peerId)}/access`, {
      method: 'POST',
      body: JSON.stringify({ agent_id: agentId, allow }),
    });
    msg.textContent = `${allow ? 'Granted' : 'Revoked'} peer/${peerId} for ${agentId}`;
    lastPeersDigest = '';
    lastAgentsDigest = '';
    await refreshAll();
  } catch (err) {
    msg.textContent = err.message;
  }
}

async function deletePeer(peerId) {
  if (!confirm(`Remove network peer "${peerId}"?`)) return;
  const msg = document.getElementById('peer-form-msg');
  try {
    await api(`/admin/api/peers/${encodeURIComponent(peerId)}/delete`, { method: 'POST', body: '{}' });
    msg.textContent = `Removed peer/${peerId}`;
    lastPeersDigest = '';
    await refreshAll();
  } catch (err) {
    msg.textContent = 'Error: ' + err.message;
  }
}

function renderPeers() {
  const el = document.getElementById('peers-list');
  if (!el) return;
  const activeAgents = agentsCache.filter(a => a.active);
  el.innerHTML = peersCache.length ? peersCache.map(p => {
    const allowedSet = new Set(p.allowed_agents || []);
    const seenTxt = p.ttl_seconds <= 0
      ? 'static'
      : (p.last_seen_seconds_ago == null ? 'never seen' : `${p.last_seen_seconds_ago}s ago`);
    const traits = p.traits || [];
    const probeNote = peerProbeMsg[p.id] || '';
    return `
      <div class="card" data-peer-card="${escHtml(p.id)}">
        <div class="meta">
          <strong>${escHtml(p.name)}</strong>
          <code>${escHtml(p.scope)}</code>
          <span class="tag ${escHtml(p.status)}">${escHtml(p.status)}</span>
          ${p.host_os ? `<span>${escHtml(p.host_os)}</span>` : ''}
          ${p.harness ? `<span>harness: <code>${escHtml(p.harness)}</code></span>` : ''}
          <span>transport: <code>${escHtml(p.transport)}</code></span>
          ${p.tools_count ? `<span><code>${p.tools_count}</code> tools</span>` : ''}
          <span>${escHtml(seenTxt)}</span>
        </div>
        ${p.description ? `<div style="font-size:13px;color:var(--muted);">${escHtml(p.description)}</div>` : ''}
        ${traits.length ? `<div class="peer-traits">${traits.map(t => `<span class="tag cap">${escHtml(t)}</span>`).join('')}</div>` : ''}
        ${p.endpoint_url ? `<div style="font-size:12px;color:var(--subtle);margin-top:4px;">Endpoint: <code>${escHtml(p.endpoint_url)}</code></div>` : ''}
        ${activeAgents.length ? `
          <div class="peer-access-row">
            <span class="peer-access-label">Allowed callers:</span>
            ${activeAgents.map(a => {
              const allowed = allowedSet.has(a.id);
              return `<button type="button" class="access-chip${allowed ? ' allowed' : ''}" onclick="togglePeerAccess('${escHtml(p.id)}', '${escHtml(a.id)}', ${!allowed})" title="${allowed ? 'Revoke' : 'Grant'} ${escHtml(p.scope)} for ${escHtml(a.id)}">${escHtml(a.id)}</button>`;
            }).join('')}
          </div>
        ` : ''}
        <div class="row" style="margin-top:12px;">
          ${p.transport !== 'none' || p.health_url ? `<button type="button" class="subtle" onclick="probePeer('${escHtml(p.id)}')">Probe</button>` : ''}
          <button type="button" class="subtle" onclick="editPeer('${escHtml(p.id)}')">Edit</button>
          <button type="button" class="subtle" onclick="togglePeerEnabled('${escHtml(p.id)}', ${!p.enabled})">${p.enabled ? 'Disable' : 'Enable'}</button>
          <button type="button" class="deny subtle" onclick="deletePeer('${escHtml(p.id)}')">Remove</button>
          ${probeNote ? `<span class="peer-probe-msg">${escHtml(probeNote)}</span>` : ''}
        </div>
      </div>
    `;
  }).join('') : '<div class="empty">No network peers registered yet. Register a workstation or VM so agents can discover it by trait.</div>';
}

function renderAudit() {
  const auditEl = document.getElementById('audit-list');
  const rows = auditCache.filter(r => {
    const uri = String(r.tool_uri || '');
    const ev = String(r.event_type || '');
    if (auditFilter === 'peer') return uri.startsWith('mcp:peer/') || uri.startsWith('peer/') || ev.startsWith('peer_');
    if (auditFilter === 'browser') return ev === 'browser_evaluate' || uri.startsWith('browser:');
    if (auditFilter === 'mcp') return ev !== 'browser_evaluate' && !uri.startsWith('browser:');
    if (auditFilter === 'flagged') return r.decision !== 'allow' && r.decision !== 'auto_approve';
    return true;
  });
  auditEl.innerHTML = rows.length ? `
    <table>
      <thead><tr><th>Agent</th><th>Surface</th><th>Tool / target</th><th>Decision</th><th>Tier</th><th>Reason</th><th>ms</th></tr></thead>
      <tbody>
        ${rows.map(r => {
          const uri = String(r.tool_uri || '');
          const isBrowser = r.event_type === 'browser_evaluate' || uri.startsWith('browser:');
          const isPeer = uri.startsWith('mcp:peer/') || uri.startsWith('peer/') || String(r.event_type || '').startsWith('peer_');
          const surfaceTag = isBrowser ? 'browser' : (isPeer ? 'peer' : r.event_type);
          return `
            <tr>
              <td><code>${escHtml(r.agent_id)}</code></td>
              <td><span class="tag ${isBrowser ? 'browser' : (isPeer ? 'online' : 'cap')}">${escHtml(surfaceTag)}</span></td>
              <td><code>${escHtml(r.tool_uri)}</code></td>
              <td><span class="tag ${escHtml(r.decision)}">${escHtml(r.decision)}</span></td>
              <td>${escHtml(r.tier)}</td>
              <td>${escHtml(r.reason)}</td>
              <td>${r.latency_ms}</td>
            </tr>
          `;
        }).join('')}
      </tbody>
    </table>
  ` : '<div class="empty">No matching audit events.</div>';
}

let refreshInFlight = false;
let lastIntegrationsDigest = '';
let lastAuditDigest = '';
let lastEscalationsDigest = '';
let lastObsDigest = '';

async function refreshAll() {
  if (refreshInFlight) return;
  refreshInFlight = true;
  try {
    const overview = await api('/admin/api/overview?audit_limit=80');
    const health = overview.health || {};
    const judge = overview.judge || {};
    const escs = overview.escalations || { escalations: [] };
    const agents = overview.agents || { agents: [] };
    const peers = overview.peers || { peers: [] };
    const integrations = overview.integrations || { integrations: [] };
    const upstreams = overview.upstreams || { upstreams: [] };
    const audit = overview.audit || { entries: [] };
    const browserObs = overview.browser_observations || { observations: [] };
    ownerKeysState = overview.owner_keys || { owner_policy_lock_active: false, passkey_credential_ids: [], keys: [] };
    const lockPill = document.getElementById('owner-lock-pill');
    if (lockPill) {
      const activeCount = (ownerKeysState.keys || []).filter(k => k.active).length;
      const passkeyCount = (ownerKeysState.passkey_credential_ids || []).length;
      if (ownerKeysState.owner_policy_lock_active) {
        lockPill.className = 'tag allow';
        lockPill.textContent = `Touch ID locked (${activeCount} key${activeCount === 1 ? '' : 's'}, ${passkeyCount} passkey${passkeyCount === 1 ? '' : 's'})`;
      } else {
        lockPill.className = 'tag escalate';
        lockPill.textContent = 'Policy lock: unlocked (enroll Touch ID Passkey)';
      }
    }

    const pill = document.getElementById('status-pill');
    pill.textContent = `Connected / ${health.judge_provider}${health.judge_model ? ' (' + health.judge_model + ')' : ''}`;
    pill.className = 'pill ok';

    const vpill = document.getElementById('vision-pill');
    vpill.classList.remove('hidden');
    vpill.textContent = health.vision_crosshair ? '· Vision crosshair ready' : '· Vision text-only';
    vpill.className = 'pill quiet';

    document.getElementById('stat-accounts').textContent = health.accounts ?? '—';
    document.getElementById('stat-upstreams').textContent = health.upstreams ?? '—';
    document.getElementById('stat-peers').textContent = (health.peers != null) ? `${health.peers_online ?? 0} / ${health.peers}` : '—';
    document.getElementById('stat-agents').textContent = health.agents ?? '—';
    document.getElementById('stat-escalations').textContent = health.pending_escalations ?? 0;
    document.getElementById('stat-browser').textContent = health.browser_observations ?? 0;

    providersCache = judge.available_providers || [];
    if (!judgeLoaded) {
      const sel = document.getElementById('judge-provider');
      sel.innerHTML = providersCache.map(p =>
        `<option value="${escHtml(p.id)}">${escHtml(p.label)}${p.available ? '' : ' [not detected]'}</option>`
      ).join('');
      sel.value = judge.judge.provider;
      const curP = providersCache.find(x => x.id === judge.judge.provider);
      document.getElementById('judge-model-suggestions').innerHTML = (curP?.suggested_models || []).map(m => `<option value="${escHtml(m)}"></option>`).join('');
      document.getElementById('judge-model').value = judge.judge.model || '';
      judgeLoaded = true;
    }

    const escDigest = JSON.stringify(escs.escalations || []);
    if (escDigest !== lastEscalationsDigest) {
      lastEscalationsDigest = escDigest;
      const escEl = document.getElementById('escalations-list');
      escEl.innerHTML = escs.escalations.length ? escs.escalations.map(e => `
        <div class="card pending">
          <div class="meta">
            <strong>${escHtml(e.agent_id)}</strong>
            <code>${escHtml(e.tool_uri)}</code>
            <span>ID <code>${escHtml(e.id)}</code></span>
          </div>
          <div><strong>Why flagged:</strong> ${escHtml(e.judge_reason)}</div>
          ${e.user_summary ? `<div style="margin-top:4px;color:var(--muted);font-size:12.5px;">User context: ${escHtml(e.user_summary)}</div>` : ''}
          <pre>${escHtml(JSON.stringify(e.tool_args, null, 2))}</pre>
          <div class="row">
            <button class="approve" onclick="resolveEsc('${escHtml(e.id)}', true)">Approve once</button>
            <button class="deny" onclick="resolveEsc('${escHtml(e.id)}', false)">Deny</button>
          </div>
        </div>
      `).join('') : '<div class="empty">No pending escalations. Aligned actions are auto-approving cleanly.</div>';
    }

    const obsList = browserObs.observations || [];
    document.getElementById('browser-status').textContent = `${obsList.length} cached session(s)`;
    const obsDigest = JSON.stringify(obsList);
    if (obsDigest !== lastObsDigest) {
      lastObsDigest = obsDigest;
      const bEl = document.getElementById('browser-obs-list');
      bEl.innerHTML = obsList.length ? `<div class="grid2">` + obsList.map(o => `
        <div class="card">
          <div class="meta">
            <span class="tag browser">${escHtml(o.scope_key)}</span>
            <code>page:${escHtml(o.page_id)}</code>
            <span>${o.age_seconds}s ago</span>
          </div>
          <div style="font-size:13px;word-break:break-all;">${escHtml(o.url || '(no URL yet)')}</div>
          <div style="font-size:12px;color:var(--subtle);margin-top:4px;">
            DOM elements: ${o.element_count} / Screenshot: ${o.has_screenshot ? 'cached (' + escHtml(o.capture_sha256.slice(0,8)) + ')' : 'none'}
          </div>
        </div>
      `).join('') + `</div>` : '<div class="empty">No active browser snapshots or captures cached (90s ephemeral TTL).</div>';
    }

    agentsCache = agents.agents || [];
    upstreamsCache = upstreams.upstreams || [];
    peersCache = peers.peers || [];
    const peersDigest = JSON.stringify([peersCache, agentsCache.map(a => [a.id, a.active]), peerProbeMsg]);
    if (peersDigest !== lastPeersDigest) {
      lastPeersDigest = peersDigest;
      renderPeers();
    }
    if (!editingAgentId) {
      const savedActive = lastSavedAgent && (Date.now() - lastSavedAgent.at) < 12000 ? `${lastSavedAgent.id}:${lastSavedAgent.count}` : '';
      const digest = JSON.stringify([agentsCache, upstreamsCache.map(u => [u.id, u.description || '']), savedActive]);
      if (digest !== lastAgentsDigest) {
        lastAgentsDigest = digest;
        renderAgents();
      }
    }

    const intDigest = JSON.stringify([integrations.integrations || [], upstreamsCache.map(u => [u.integration_id, u.id])]);
    if (intDigest !== lastIntegrationsDigest) {
      lastIntegrationsDigest = intDigest;
      const upByInteg = {};
      for (const u of upstreamsCache) {
        (upByInteg[u.integration_id] = upByInteg[u.integration_id] || []).push(u);
      }
      const intEl = document.getElementById('integrations-list');
      intEl.innerHTML = `<div class="grid2">` + integrations.integrations.map(i => {
        const insts = upByInteg[i.id] || [];
        return `
          <div class="card">
            <div class="meta">
              <strong>${escHtml(i.display_name)}</strong>
              <code>mcp:${escHtml(i.id)}</code>
              <span class="tag cap">${escHtml(i.source)}</span>
            </div>
            <div style="font-size:12.5px;color:var(--muted);margin-bottom:6px;">${escHtml(i.description || '')}</div>
            ${i.plain_english_guidance ? `<div style="font-size:12.5px;color:var(--subtle);margin-bottom:6px;">${escHtml(i.plain_english_guidance)}</div>` : ''}
            <div style="font-size:12px;color:var(--subtle);">Active instances: ${insts.length ? insts.map(u => `<code>${escHtml(u.id)}</code>`).join(', ') : 'none yet'}</div>
          </div>
        `;
      }).join('') + `</div>`;
    }

    const entries = audit.entries || [];
    const auditDigest = JSON.stringify(entries.map(r => [r.id, r.decision, r.latency_ms]));
    if (auditDigest !== lastAuditDigest) {
      lastAuditDigest = auditDigest;
      auditCache = entries;
      renderAudit();
    }
  } catch (err) {
    document.getElementById('status-pill').textContent = 'Auth required';
    document.getElementById('status-pill').className = 'pill';
  } finally {
    refreshInFlight = false;
  }
}

if (tokenInput.value && !document.hidden) refreshAll();
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && tokenInput.value) refreshAll();
});
setInterval(() => {
  if (!document.hidden && tokenInput.value) refreshAll();
}, 10000);
</script>
</body>
</html>
"""
