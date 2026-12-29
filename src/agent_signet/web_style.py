"""Shared styles for the Hub and sign-in return page. No external requests."""

CSS = """
:root {
  color-scheme: light;
  --paper:#f8f7f4; --ink:#141415; --muted:#64635f; --subtle:#676763;
  --surface:#fff; --raised:#f4f3f0; --line:#e5e3de; --edge:#d8d6d1;
  --ok:#206249; --warn:#88500a; --red:#a5322c;
  --mono:ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  --shadow:0 2px 3px #231e1503, 0 14px 36px -22px #3325101a;
}
@media (prefers-color-scheme:dark) {
  :root {
    color-scheme:dark;
    --paper:#111112; --ink:#f8f7f4; --muted:#b3b2ae; --subtle:#a2a19f;
    --surface:#1b1b1c; --raised:#242425; --line:#323233; --edge:#474747;
    --ok:#92d3ac; --red:#ffa29a; --warn:#f5c687; --shadow:none;
  }
}
* { box-sizing:border-box }
body {
  margin:0; font:400 15px/1.5 -apple-system,BlinkMacSystemFont,"Helvetica Neue",Arial,sans-serif;
  letter-spacing:-.014em; -webkit-font-smoothing:antialiased;
  background:var(--paper); color:var(--ink); overflow-wrap:anywhere;
}
[hidden], .hidden { display:none!important }
a, button, input, select, textarea { font:inherit; letter-spacing:inherit; color:inherit }
a { text-underline-offset:4px }
a:hover, summary:hover { color:var(--ink) }
button, .button {
  display:inline-flex; align-items:center; justify-content:center; gap:8px; min-height:40px;
  padding:8px 18px; background:var(--surface); border:1px solid var(--edge); border-radius:40px;
  font-size:14px; font-weight:500; text-decoration:none; cursor:pointer;
  transition:background .15s,color .15s,border-color .15s;
}
button:hover, .button:hover { background:var(--raised); border-color:var(--muted) }
button:disabled { opacity:.55; cursor:wait }
.primary, .approve { background:var(--ink); border-color:var(--ink); color:var(--paper) }
.primary:hover, .approve:hover { color:var(--paper); background:color-mix(in srgb,var(--ink) 82%,var(--paper)) }
.deny:hover { border-color:var(--red); color:var(--red) }
:focus-visible { outline:2px solid var(--ink); outline-offset:4px }
button svg, a svg { flex:none }
input, select, textarea {
  min-width:0; width:100%; border:1px solid var(--edge); border-radius:10px; background:var(--surface);
  padding:10px 12px; min-height:44px; font-size:15px; text-overflow:ellipsis;
}
input::placeholder { color:var(--subtle) }
input[type=checkbox] { width:17px; height:17px; min-height:0; accent-color:var(--ink); flex:none }
label, summary { font-size:14px; font-weight:500 }
summary { color:var(--muted); cursor:pointer; width:fit-content }
h1,h2,h3,p,dl,dd { margin:0 }
h1,h2,h3,strong,b { font-weight:550 }
h1,h2 { font-size:clamp(38px,4.1vw,54px); font-weight:500; letter-spacing:-.045em; line-height:1.08 }
h3 { font-size:24px; letter-spacing:-.04em; line-height:1.25 }
code, pre, .grant-item-id, .grant-chip { font:400 12px/1.5 var(--mono); letter-spacing:-.015em }
pre { white-space:pre-wrap; overflow-wrap:anywhere; margin:12px 0; background:var(--raised); padding:16px; border-radius:10px }
.brand { width:166px; line-height:0; display:block; text-decoration:none }
.brand svg { width:100%; height:auto }
.brand svg g { fill:var(--ink) }
.gate { min-height:100svh; padding:28px; display:grid; place-items:center }
.entry { width:min(368px,100%); min-width:0; display:flex; flex-direction:column; align-items:stretch }
.entry .brand { width:235px; align-self:center; margin:0 0 54px }
.entry label { margin-bottom:8px }
.entry input { border-radius:13px; height:52px; padding-inline:16px }
.entry button,.entry .button { min-height:48px; font-size:16px; margin-top:16px }
.entry h1 { font-size:33px; margin-bottom:12px }
.entry p { color:var(--muted); margin:8px 0; font-size:15px }
.entry [role=alert], .warning { color:var(--red) }
.entry [role=alert]:empty,.warning:empty { display:none }
.entry .hint { margin-top:20px; text-align:center; font-size:13px }
.result { text-align:center }
header { border-bottom:1px solid var(--line); background:var(--surface) }
.head-inner {
  max-width:1480px; margin:auto; padding:0 clamp(24px,4vw,70px); min-height:84px;
  display:flex; align-items:center; justify-content:space-between; gap:24px;
}
nav { display:flex; align-items:center; gap:clamp(20px,2.35vw,42px); color:var(--muted); font-size:15px }
nav a,nav summary { text-decoration:none; display:flex; gap:8px; align-items:center; position:relative; padding:10px 0; font-weight:450; font-size:inherit }
nav summary::-webkit-details-marker { display:none }
nav summary { list-style:none }
nav [aria-current], nav details:has([aria-current]) summary { color:var(--ink); font-weight:550 }
nav > [aria-current]:after, .tab.active:after {
  content:""; position:absolute; inset:auto 0 -10px; height:2px; border-radius:2px; background:var(--ink)
}
nav > [aria-current]:after { bottom:-21px }
#status-pill.stale::before { background:var(--warn) }
#queue-count { border-radius:50px; min-width:21px; padding:0 5px; line-height:21px; font-size:12px; text-align:center; background:var(--ink); color:var(--paper) }
#more { position:relative }
#more[open] summary svg { transform:rotate(180deg) }
.popover { position:absolute; z-index:5; right:0; top:49px; min-width:208px; background:var(--surface); border:1px solid var(--line); box-shadow:0 14px 38px #0001; padding:8px; border-radius:16px }
.popover a { padding:10px 12px; border-radius:9px }
.popover a:hover,.popover [aria-current] { background:var(--raised) }
.quiet { color:var(--muted); border:none; background:none; min-height:40px; padding:4px 8px }
.quiet:hover { color:var(--ink); background:var(--raised) }
#toggle-menu { display:none }
#status-pill,.live { display:inline-flex; align-items:center; gap:9px; font-size:13px; color:var(--muted) }
#status-pill::before,.live::before { content:""; width:7px; height:7px; border-radius:50%; background:var(--ok) }
#workspace main { padding:clamp(44px,6vw,84px) 0 90px; width:min(960px,90%); margin:auto }
section { margin:auto; max-width:100% }
#page-approvals { max-width:764px }
.sec-head { display:flex; gap:12px; align-items:center; justify-content:space-between; flex-wrap:wrap; margin-bottom:32px }
.sec-desc { color:var(--muted); margin-top:10px; font-size:16px }
.sec-head .empty { width:100%; margin:0 }
.sec-head .empty:empty { display:none }
.row,.meta,.grant-actions,.grant-toolbar,.grant-chips,.peer-traits,.peer-access-row { display:flex; gap:10px; flex-wrap:wrap; align-items:center }
.row > *, .meta > *, .grant-toolbar > *, .grant-actions > * { max-width:100%; min-width:0 }
.empty { color:var(--muted); font-size:14px }
div.empty:only-child { padding:32px 0 }
.stats,.grid2,.grant-grid,.form-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,258px),1fr)); gap:16px }
.grid2 { grid-template-columns:repeat(auto-fit,minmax(min(100%,365px),1fr)) }
.stat, .card, .sheet { background:var(--surface); border:1px solid var(--line); border-radius:20px; padding:clamp(20px,2.6vw,34px); box-shadow:var(--shadow); min-width:0 }
.stat .val { font-size:36px; letter-spacing:-.045em; margin-top:10px }
.stat .label, .meta, .peer-access-label, .grant-count, .grant-note, .peer-probe-msg { color:var(--muted); font-size:14px }
.card+.card { margin-top:16px }
.grid2 .card { margin:0 }
.meta { margin-bottom:12px; gap:10px 16px }
.meta strong { color:var(--ink); font-size:19px; letter-spacing:-.03em }
.pending { padding:clamp(24px,3.2vw,38px); color:var(--ink); font-size:15px }
.request { display:flex; justify-content:space-between; align-items:center; gap:14px; margin-bottom:22px; flex-wrap:wrap }
.request h3 { font-size:clamp(24px,3.2vw,30px); letter-spacing:-.035em }
.request small, .request code { color:var(--muted); display:block; margin-top:5px }
.request .owner { background:var(--raised); padding:7px 14px; font-size:14px; border-radius:30px; display:flex; align-items:center; gap:7px }
.pending dl { border-block:1px solid var(--line); padding:16px 0; display:grid; gap:10px; grid-template-columns:minmax(90px,28%) 1fr }
.pending dt { color:var(--muted) }
.pending dd { font-weight:500; white-space:pre-wrap; min-width:0 }
.pending dd code { display:block }
.request-note { padding-top:17px; line-height:1.5 }
.request-note p { display:grid; grid-template-columns:minmax(90px,28%) 1fr; gap:10px; margin-top:6px }
.request-note bdi { white-space:pre-wrap }
.request-note span { color:var(--muted) }
.pending details { margin:14px 0 0; font-size:14px; color:var(--muted) }
.pending details[open] summary { margin-bottom:10px }
.decisions { margin-top:28px; gap:10px; width:fit-content; max-width:100% }
.decisions button { font-size:16px; padding:0 25px; height:46px; min-width:108px }
.complete { padding:clamp(56px,10vw,105px) 0; text-align:center }
.complete svg { display:block; height:66px; width:auto; margin:auto auto 24px; fill:var(--ink) }
.complete a { display:inline-block; margin:14px 0; color:var(--muted); font-size:15px }
.tabs { display:flex; gap:24px; border-bottom:1px solid var(--line); margin-bottom:24px; overflow:auto }
.tab,.tab:hover { position:relative; flex:none; padding:0 0 13px; border:0; border-radius:0; background:none; color:var(--muted); font-size:15px }
.tab:focus-visible { outline-offset:-2px }
.tab.active,.tab:hover { color:var(--ink) }
.tab.active:after { bottom:0 }
.field { min-width:0; display:flex; flex-direction:column; gap:7px }
.form-grid { margin-bottom:20px }
.tag, .grant-chip, .grant-saved { padding:4px 9px; border-radius:7px; background:var(--raised); color:var(--muted); font-size:12px }
.tag.allow, .tag.online,.tag.auto_approve,.grant-saved,.allowed { color:var(--ok) }
.tag.deny,.tag.offline,.tag.disabled { color:var(--red) }
.tag.escalate, .tag.ask { color:var(--warn) }
.peer-access-row,.peer-traits,.grant-chips,.grant-note { margin:12px 0 }
.access-chip, .subtle { padding:6px 13px; min-height:35px }
.access-chip.allowed,.grant-item.checked { border-color:var(--ok); background:color-mix(in srgb,var(--ok) 5%,var(--surface)) }
.grant-editor { border-top:1px solid var(--line); padding-top:20px; margin-top:20px }
.grant-toolbar input { flex:1 1 245px }
.grant-grid { margin:18px 0; max-height:435px; overflow:auto; padding:4px }
.grant-item { display:flex; gap:10px; align-items:flex-start; padding:14px; border:1px solid var(--line); border-radius:12px; cursor:pointer }
.grant-item-body { display:grid; gap:5px; min-width:0 }
.grant-item-desc { font-size:13px; font-weight:400; color:var(--muted) }
.grant-custom-form,.grant-actions { margin-top:16px }
.bulk-sheet { margin-bottom:22px }
.bulk-head { display:flex; align-items:center; justify-content:space-between; gap:12px; border-bottom:1px solid var(--line); margin-bottom:20px }
.bulk-head .tabs { margin-bottom:-1px; border-bottom:0 }
.bulk-head .quiet { min-height:32px; padding:4px 10px; margin-bottom:8px }
.bulk-cols { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:20px; align-items:start }
.bulk-col { display:flex; flex-direction:column; gap:10px; min-width:0 }
.bulk-col-head { display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap }
.bulk-col-head h3 { font-size:15px; font-weight:550; letter-spacing:-.02em; display:inline-flex; align-items:center; gap:8px }
.bulk-list { display:flex; flex-direction:column; gap:8px; max-height:340px; overflow:auto; padding:2px }
.bulk-row { display:flex; gap:10px; align-items:center; justify-content:space-between; padding:11px 13px; border:1px solid var(--line); border-radius:12px; cursor:pointer; transition:border-color .15s,background .15s }
.bulk-row:hover { border-color:var(--edge); background:var(--raised) }
.bulk-row.checked { border-color:var(--ok); background:color-mix(in srgb,var(--ok) 5%,var(--surface)) }
.bulk-row.checked.revoke-mode { border-color:var(--red); background:color-mix(in srgb,var(--red) 6%,var(--surface)) }
.bulk-row-main { display:flex; align-items:center; gap:10px; min-width:0; flex:1 }
.bulk-row-text { display:grid; gap:2px; min-width:0 }
.bulk-row-sub { font-size:12.5px; font-weight:400; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis }
.bulk-foot { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-top:20px; padding-top:16px; border-top:1px solid var(--line) }
.bulk-summary { font-size:13.5px; color:var(--muted) }
.mini-btn { min-height:28px; padding:3px 10px; font-size:12px; border-radius:20px }
.inst-chip { display:inline-flex; align-items:center; min-height:0; padding:3px 9px; border-radius:7px; background:var(--raised); border:1px solid var(--line); font:400 12px/1.5 var(--mono); color:var(--ink) }
.inst-chip:hover { border-color:var(--muted); background:var(--surface) }
.deny-solid { background:var(--red); border-color:var(--red); color:var(--paper) }
.deny-solid:hover { background:color-mix(in srgb,var(--red) 84%,var(--paper)); border-color:var(--red); color:var(--paper) }
@media(max-width:760px) { .bulk-cols { grid-template-columns:1fr } }
.audit-row { border-bottom:1px solid var(--line) }
.audit-row:last-child { border:0 }
.audit-row summary { display:grid; grid-template-columns:minmax(90px,1.5fr) minmax(80px,3.3fr) max-content 20px; gap:14px; align-items:center; padding:16px 0; width:100%; color:var(--ink); list-style:none }
.audit-row summary::-webkit-details-marker { display:none }
.audit-row summary:after { content:"+"; color:var(--muted); font-size:20px; text-align:center }
.audit-row[open] summary:after { content:"−" }
.audit-row p { margin:0 0 12px; white-space:pre-wrap }
.audit-row small { display:block; color:var(--muted); padding-bottom:16px }
@media(max-width:880px) {
  .head-inner { min-height:68px; flex-wrap:wrap; gap:0; padding:0 5% }
  .brand { width:150px }
  #toggle-menu { display:flex; margin:12px 0; width:44px; height:44px }
  nav,#status-pill { display:none }
  nav.open { display:flex; flex-direction:column; gap:3px; align-items:stretch; width:100%; padding-bottom:12px }
  nav > [aria-current]:after { display:none }
  .popover { position:static; box-shadow:none; padding:0 0 6px 12px; border:none }

  .sec-head { margin-bottom:24px }
  input, select { font-size:16px }
}
@media(max-width:560px) {
  .head-inner .brand { width:143px }
  #workspace main { padding-top:36px; width:91% }
  .sec-head h2 { font-size:36px }
  .sec-desc { font-size:15px }
  .pending { padding:22px }
  .request { gap:12px; margin-bottom:16px }
  .request .owner { order:-1; font-size:13px; padding:4px 10px }
  .request > div:first-child { width:100% }
  .pending dl,.request-note p { grid-template-columns:32% 1fr; font-size:14px }
  .decisions { width:100%; gap:8px }
  .decisions button { flex:1; min-width:0; padding:0 12px }
  .audit-row summary { grid-template-columns:1fr auto 14px; gap:6px 8px }
  .audit-row summary code { grid-row:2; grid-column:1 / -1 }
  .tabs { gap:16px }
  .stats { grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px }
  .stat { padding:16px }
  .card,.sheet { border-radius:16px }
}
"""
