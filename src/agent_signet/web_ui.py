"""Self-contained Agent Signet Hub pages."""

import html

from .brand import FAVICON, MARK, lockup
from .web_style import CSS

_HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Agent Signet</title>
""" + FAVICON + "<style>" + CSS + "</style></head><body>"

_BRAND = '<div class="brand">' + lockup("currentColor") + '</div>'


def oauth_result(title: str, detail: str, ok: bool) -> str:
    """Return only the outcome to the originating tab. Keep provider text escaped."""
    return (
        _HEAD + '<div class="gate"><main class="entry result">' + _BRAND
        + f"<h1>{html.escape(title)}</h1><p>{html.escape(detail)}</p>"
        + '<a class="button primary" href="/">Return to Agent Signet</a></main></div>'
        + "<script>if(window.opener)window.opener.postMessage({type:'signet-oauth-complete',ok:"
        + ("true" if ok else "false") + "}, '*')</script></body></html>"
    )


DASHBOARD_HTML = _HEAD + """
<div class="gate" id="gate">
  <form class="entry" id="auth" method="post">
    """ + _BRAND + """
    <label for="admin-token">Admin token</label>
    <input id="admin-token" type="password" autocomplete="current-password" required placeholder="Enter your hub token">
    <p role="alert" id="auth-error"></p>
    <button class="primary" type="submit" id="connect">Connect</button>
    <p class="hint">This browser saves your token until you disconnect.</p>
  </form>
</div>
<div id="workspace" hidden>
<header>
  <div class="head-inner">
    <a href="#approvals" aria-label="Agent Signet home">""" + _BRAND + """</a>
    <button class="quiet" id="toggle-menu" aria-label="Menu" aria-controls="nav" aria-expanded="false">
      <svg viewBox="0 0 24 24" width="24" height="24" aria-hidden="true"><path d="M2 8h20M2 16h20" fill="none" stroke="currentColor" stroke-width="1.7"/></svg>
    </button>
    <nav id="nav" aria-label="Hub">
      <a href="#approvals">Approvals <span id="queue-count" hidden></span></a>
      <a href="#audit">Activity</a>
      <a href="#agents">Agents</a>
      <a href="#accounts">Add account</a>
      <details id="more">
        <summary>Hub <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 6l5 5 5-5" stroke="currentColor" stroke-width="1.5" fill="none"/></svg></summary>
        <div class="popover">
          <a href="#overview">Overview</a>
          <a href="#integrations">Integrations</a>
          <a href="#peers">Network</a>
          <a href="#feedback">Feedback <span id="feedback-count" hidden></span></a>
          <a href="#browser">Browser sessions</a>
          <a href="#judge">Alignment judge</a>
          <button class="quiet" id="disconnect">Disconnect</button>
        </div>
      </details>
    </nav>
    <span id="status-pill" role="status">Connected</span>
  </div>
</header>
<main>
  <p role="alert" class="warning" id="notice"></p>
  <section id="page-approvals" hidden>
    <div class="sec-head">
      <div>
        <h2>Approvals</h2>
        <p class="sec-desc" id="pending-summary" role="status"></p>
      </div>
      <button id="refresh" class="quiet" onclick="refreshAll()" title="Refresh requests" aria-label="Refresh requests">
        <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
          <path d="M20 10a8 8 0 1 0-.86 6M20 4v6h-6"/>
        </svg>
      </button>
    </div>
    <div id="escalations-list"></div>
    <div id="clear" class="complete" hidden>
      <svg viewBox="0 0 100 100" aria-hidden="true">""" + MARK + """</svg>
      <h3>No requests waiting</h3>
      <a href="#audit">View activity</a>
    </div>
  </section>
  <section id="page-overview" hidden>
    <div class="sec-head"><h2>Hub overview</h2></div>
    <div class="stats" aria-label="Hub overview">
      <div class="stat"><div class="label">Vault accounts</div><div class="val" id="stat-accounts">—</div></div>
      <div class="stat"><div class="label">Upstreams</div><div class="val" id="stat-upstreams">—</div></div>
      <div class="stat"><div class="label">Online peers</div><div class="val" id="stat-peers">—</div></div>
      <div class="stat"><div class="label">Scoped agents</div><div class="val" id="stat-agents">—</div></div>
      <div class="stat"><div class="label">Pending approvals</div><div class="val" id="stat-escalations">—</div></div>
      <div class="stat"><div class="label">Open feedback</div><div class="val" id="stat-feedback">—</div></div>
      <div class="stat"><div class="label">Browser sessions</div><div class="val" id="stat-browser">—</div></div>
    </div>
  </section>
  <section id="page-audit" hidden>
    <div class="sec-head">
      <div>
        <h2>Activity</h2>
      </div>
    </div>
    <div class="sheet">
      <div class="tabs">
        <button id="af-all" class="tab active" onclick="setAuditFilter('all')">All</button>
        <button id="af-peer" class="tab" onclick="setAuditFilter('peer')">Network</button>
        <button id="af-browser" class="tab" onclick="setAuditFilter('browser')">Browser</button>
        <button id="af-mcp" class="tab" onclick="setAuditFilter('mcp')">MCP</button>
        <button id="af-flagged" class="tab" onclick="setAuditFilter('flagged')">Flagged</button>
      </div>
      <div id="audit-list">—</div>
    </div>
  </section>
  <section id="page-agents" hidden>
    <div class="sec-head">
      <div>
        <h2>Agents</h2>
        <p class="sec-desc">Manage account grants, protection tiers, and Touch ID policy lock.</p>
      </div>
      <div class="row" style="flex-wrap:wrap;gap:8px;align-items:center;">
        <button type="button" id="toggle-bulk-grant-btn" class="primary subtle" onclick="toggleBulkGrantPanel()">Bulk apply grants</button>
        <span id="owner-lock-pill" class="tag cap">Policy lock: checking...</span>
        <button type="button" class="subtle" onclick="enrollOwnerPasskey()">+ Enroll Touch ID Passkey</button>
      </div>
    </div>
    <div id="owner-lock-msg" class="empty" style="margin-bottom:10px;"></div>
    <div id="bulk-grant-panel" class="sheet bulk-sheet" hidden>
      <div class="bulk-head">
        <div class="tabs" role="tablist" aria-label="Bulk grant action">
          <button type="button" id="bg-mode-grant" class="tab active" role="tab" aria-selected="true" onclick="setBulkGrantMode('grant')">Grant access</button>
          <button type="button" id="bg-mode-revoke" class="tab" role="tab" aria-selected="false" onclick="setBulkGrantMode('revoke')">Revoke access</button>
        </div>
        <button type="button" class="quiet" onclick="closeBulkGrantPanel()" aria-label="Close bulk apply">Close</button>
      </div>
      <div class="bulk-cols">
        <div class="bulk-col">
          <div class="bulk-col-head">
            <h3>Agents <span id="bg-agents-count" class="grant-count"></span></h3>
            <div class="row" style="gap:6px;">
              <button type="button" id="bg-agents-all-btn" class="mini-btn" onclick="bulkSelectAgents('all')">All</button>
              <button type="button" id="bg-agents-needed-btn" class="mini-btn" onclick="bulkSelectAgents('needed')">Missing</button>
              <button type="button" class="mini-btn" onclick="bulkSelectAgents('none')">Clear</button>
            </div>
          </div>
          <input id="bg-agent-filter" type="search" aria-label="Filter agents" placeholder="Filter agents (e.g. vps, hermes, codex)..." oninput="onBulkAgentFilter(this)" />
          <div id="bg-agents-list" class="bulk-list"></div>
        </div>
        <div class="bulk-col">
          <div class="bulk-col-head">
            <h3>Vault accounts <span id="bg-accounts-count" class="grant-count"></span></h3>
            <div class="row" style="gap:6px;">
              <button type="button" id="bg-accounts-all-btn" class="mini-btn" onclick="bulkSelectAccounts('all')">All</button>
              <button type="button" class="mini-btn" onclick="bulkSelectAccounts('none')">Clear</button>
            </div>
          </div>
          <input id="bg-account-filter" type="search" aria-label="Filter accounts" placeholder="Filter accounts (e.g. instagram, github)..." oninput="onBulkAccountFilter(this)" />
          <div id="bg-accounts-list" class="bulk-list"></div>
        </div>
      </div>
      <div class="bulk-foot">
        <div class="row" style="gap:10px;align-items:center;">
          <button type="button" id="bg-apply-btn" class="approve" onclick="applyBulkGrants()" disabled>Select agents and accounts</button>
          <button type="button" onclick="closeBulkGrantPanel()">Cancel</button>
          <span id="bg-summary" class="bulk-summary" role="status"></span>
        </div>
        <span id="bg-msg" class="empty" role="status"></span>
      </div>
    </div>
    <div class="sec-body">
      <div id="agents-list">—</div>
    </div>
  </section>
  <section id="page-accounts" hidden>
    <div class="sec-head">
      <div>
        <h2>Add account</h2>
        <p class="sec-desc">Credentials are encrypted in your vault.</p>
      </div>
    </div>
    <div class="sheet">
      <div class="tabs">
        <button id="mode-oauth" class="tab active" onclick="setConnectMode('oauth')">OAuth</button>
        <button id="mode-token" class="tab" onclick="setConnectMode('token')">API key or token</button>
      </div>

      <div id="connect-oauth">
        <div class="form-grid">
          <div class="field">
            <label for="oa-preset">Preset provider</label><select id="oa-preset" onchange="applyOAuthPreset()">
              <option value="google-workspace">Google Workspace</option>
              <option value="google-drive">Google Drive (OAuth2)</option>
              <option value="google-calendar">Google Calendar (OAuth2)</option>
              <option value="google-colab">Google Colab (OAuth2 — Official Colab MCP)</option>
              <option value="google-gmail">Google Gmail (OAuth2)</option>
              <option value="google-play">Google Play Developer API (OAuth2)</option>
              <option value="github">GitHub (OAuth2)</option>
              <option value="freeagent">FreeAgent (OAuth2)</option>
              <option value="instagram">Instagram Graph API (OAuth2)</option>
              <option value="youtube">YouTube Data &amp; Analytics API (OAuth2)</option>
              <option value="slack">Slack (OAuth2)</option>
              <option value="linear">Linear (OAuth2)</option>
              <option value="custom">Custom OAuth2 Provider</option>
            </select>
          </div>
          <div class="field"><label for="oa-integ">Integration ID</label><input id="oa-integ" value="google-workspace" /></div>
          <div class="field"><label for="oa-inst">Instance slug</label><input id="oa-inst" placeholder="personal / work" value="work" /></div>
          <div class="field"><label for="oa-label">Label</label><input id="oa-label" placeholder="Work Gmail" /></div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="oa-auth-url">Authorize URL</label><input id="oa-auth-url" /></div>
          <div class="field"><label for="oa-tok-url">Token URL</label><input id="oa-tok-url" /></div>
          <div class="field"><label for="oa-scopes">Scopes</label><input id="oa-scopes" /></div>
          <div class="field"><label for="oa-style">Token auth style</label><select id="oa-style"><option value="post">Form POST</option><option value="basic">HTTP Basic</option></select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="oa-client-id">OAuth Client ID</label><input id="oa-client-id" placeholder="Client ID" /></div>
          <div class="field"><label for="oa-client-secret">OAuth Client Secret (optional for PKCE)</label><input id="oa-client-secret" type="password" placeholder="Client Secret" /></div>
          <div class="field"><label for="oa-redirect">Redirect URI (register in provider app)</label><input id="oa-redirect" /></div>
        </div>
        <div class="row">
          <button class="approve" onclick="startOAuthFlow()">Continue in browser</button>
          <span id="oa-msg" class="empty"></span>
          <button type="button" id="oa-bulk-btn" class="subtle hidden" onclick="openBulkGrantForSaved('oauth')">Grant to agents →</button>
        </div>
      </div>

      <div id="connect-token" class="hidden">
        <div class="form-grid">
          <div class="field"><label for="tk-integ">Integration ID</label><input id="tk-integ" placeholder="github / supabase / netlify / porkbun" /></div>
          <div class="field"><label for="tk-inst">Instance slug</label><input id="tk-inst" placeholder="personal / prod" value="default" /></div>
          <div class="field"><label for="tk-label">Label</label><input id="tk-label" placeholder="Production Account" /></div>
          <div class="field"><label for="tk-auth-type">Auth type</label><select id="tk-auth-type">
              <option value="bearer">Bearer Token / PAT</option>
              <option value="api_key">API Key / Env Secret</option>
            </select>
          </div>
        </div>
        <div class="form-grid">
          <div class="field"><label for="tk-secret">Token or secret value (encrypted at rest)</label><input id="tk-secret" type="password" placeholder="ghp_... / sbp_..." /></div>
          <div class="field"><label for="tk-url">Optional MCP HTTP URL</label><input id="tk-url" placeholder="https://..." /></div>
        </div>
        <div class="row">
          <button class="approve" onclick="saveSecretAccount()">Save to vault</button>
          <span id="tk-msg" class="empty"></span>
          <button type="button" id="tk-bulk-btn" class="subtle hidden" onclick="openBulkGrantForSaved('token')">Grant to agents →</button>
        </div>
      </div>
    </div>
  </section>
  <section id="page-integrations" hidden>
    <div class="sec-head">
      <div>
        <h2>Integrations</h2>
      </div>
    </div>
    <div class="sec-body">
      <div id="integrations-list">—</div>
    </div>
  </section>
  <section id="page-peers" hidden>
    <div class="sec-head">
      <div>
        <h2>Network</h2>
      </div>
      <button id="toggle-peer-form-btn" onclick="togglePeerForm()">Register peer</button>
      <span id="peer-form-msg" class="empty" role="status"></span>
    </div>
    <div class="sec-body">
      <div id="peer-register-panel" class="sheet hidden" style="margin-top:0;margin-bottom:18px;">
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
      <div id="peers-list">No network peers registered yet.</div>
    </div>
  </section>
  <section id="page-feedback" hidden>
    <div class="sec-head">
      <div>
        <h2>MCP feedback &amp; patterns</h2>
        <p class="sec-desc">Actionable friction reported by agents via <code>signet_feedback</code>, zero-hit searches, and tool errors.</p>
      </div>
      <div class="row" style="gap:8px;align-items:center;">
        <span id="feedback-digest-msg" class="empty" role="status"></span>
        <button id="run-digest-btn" class="approve" onclick="runPatternsDigest()">Run Patterns digest</button>
      </div>
    </div>
    <div id="feedback-digest-wrap" class="sec-body" hidden style="margin-bottom:18px;">
      <div id="feedback-digest-list"></div>
    </div>
    <div class="sheet" style="margin-bottom:18px;">
      <div class="tabs">
        <button id="fb-open" class="tab active" onclick="setFeedbackFilter('open')">Open</button>
        <button id="fb-all" class="tab" onclick="setFeedbackFilter('all')">All</button>
        <button id="fb-resolved" class="tab" onclick="setFeedbackFilter('resolved')">Resolved</button>
      </div>
      <div id="feedback-list"><div class="empty">No agent feedback recorded yet.</div></div>
    </div>
    <div class="sheet">
      <h3 style="margin:0 0 10px 0;font-size:14px;">Recent search misses &amp; tool errors</h3>
      <div id="telemetry-summary-list"><div class="empty">No search misses or tool errors yet.</div></div>
    </div>
  </section>
  <section id="page-browser" hidden>
    <div class="sec-head">
      <div>
        <h2>Browser sessions</h2>
        <p class="sec-desc">Snapshots expire after 90 seconds.</p>
      </div>
      <span id="browser-status" class="empty"></span>
    </div>
    <div class="sec-body">
      <div id="browser-obs-list">No active sessions.</div>
    </div>
  </section>
  <section id="page-judge" hidden>
    <div class="sec-head">
      <div>
        <h2>Alignment judge</h2>
        <p class="sec-desc">Choose how Signet checks an action against your instructions.</p>
      </div>
      <span id="judge-state" class="empty"></span>
      <span id="vision-pill" class="empty"></span>
      <span id="judge-msg" class="empty" role="status"></span>
    </div>
    <div class="sheet">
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
        <button class="approve" onclick="saveJudge()">Save changes</button>
        <button onclick="testJudge()">Test alignment</button>
        <button onclick="testBrowserJudge()">Test browser judge</button>
      </div>
    </div>
  </section>
</main>
</div>

<script>

const get = id => document.getElementById(id);
const auth = get('auth');
const nav = get('nav');
const more = get('more');
const menu = get('toggle-menu');
const tokenKey = 'agent_signet_admin_token';
const tokenInput = get('admin-token');
let token = localStorage.getItem(tokenKey) || '';
let connected = false;

function setMenu(open) {
  nav.classList.toggle('open', open);
  menu.setAttribute('aria-expanded', String(open));
  if (!open) more.open = false;
}

function showSection() {
  const page = get('page-' + location.hash.slice(1)) || get('page-approvals');
  document.querySelectorAll('main > section').forEach(section => section.hidden = section !== page);
  for (const link of nav.querySelectorAll('a')) {
    if (link.hash === '#' + page.id.slice(5)) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  document.title = connected ? page.querySelector('h2').textContent + ' · Agent Signet' : 'Agent Signet';
  setMenu(false);
  window.scrollTo(0, 0);
}

menu.addEventListener('click', () => setMenu(!nav.classList.contains('open')));
nav.addEventListener('click', ev => {
  if (ev.target.closest('a')) setMenu(false);
});
document.addEventListener('click', ev => {
  if (!more.contains(ev.target)) more.open = false;
});
document.addEventListener('keydown', ev => {
  if (ev.key !== 'Escape') return;
  if (more.open) {
    more.open = false;
    more.querySelector('summary').focus();
  } else if (nav.classList.contains('open')) {
    setMenu(false);
    menu.focus();
  } else if (bulkGrantOpen) {
    closeBulkGrantPanel();
  }
});
window.addEventListener('hashchange', showSection);
get('disconnect').addEventListener('click', () => {
  localStorage.removeItem(tokenKey);
  location.reload();
});
window.addEventListener('storage', ev => {
  if (ev.key === tokenKey && ev.newValue !== token) location.reload();
});
auth.addEventListener('submit', ev => {
  ev.preventDefault();
  if (refreshInFlight) return;
  token = tokenInput.value.trim();
  if (token) refreshAll();
});

let providersCache = [];
let auditCache = [];
let agentsCache = [];
let cronMandatesCache = [];
let upstreamsCache = [];
let peersCache = [];
let peerProbeMsg = {};
let auditFilter = 'all';
let judgeLoaded = false;
let editingAgentId = null;
let editingCronAgentId = null;
let editingCronDraft = null;
let editingDraft = [];
let grantFilterText = '';
let lastSavedAgent = null;
let lastBulkSavedIds = {};
let lastAgentsDigest = '';
let lastPeersDigest = '';
let bulkGrantOpen = false;
let bulkGrantMode = 'grant';
let bulkSelectedAgents = new Set();
let bulkSelectedAccounts = new Set();
let bulkAgentFilter = '';
let bulkAccountFilter = '';
let lastSavedUpstreamTargets = { oauth: '', token: '' };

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
  'google-play': {
    integ: 'google-play',
    auth: 'https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent',
    token: 'https://oauth2.googleapis.com/token',
    scopes: 'https://www.googleapis.com/auth/androidpublisher https://www.googleapis.com/auth/userinfo.email',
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
  'instagram': {
    integ: 'instagram',
    auth: 'https://www.instagram.com/oauth/authorize?enable_fb_login=0&force_authentication=1',
    token: 'https://api.instagram.com/oauth/access_token',
    scopes: 'instagram_business_basic,instagram_business_content_publish,instagram_business_manage_insights,instagram_business_manage_comments,instagram_business_manage_messages',
    style: 'post',
  },
  'youtube': {
    integ: 'youtube',
    auth: 'https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=select_account+consent',
    token: 'https://oauth2.googleapis.com/token',
    scopes: 'https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.force-ssl https://www.googleapis.com/auth/yt-analytics.readonly https://www.googleapis.com/auth/userinfo.email',
    style: 'post',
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

let feedbackFilter = 'open';
let feedbackCache = [];
let telemetrySummaryCache = {};
let lastFeedbackDigest = '';

function setFeedbackFilter(mode) {
  feedbackFilter = mode;
  for (const k of ['open', 'all', 'resolved']) {
    const el = document.getElementById('fb-' + k);
    if (el) el.classList.toggle('active', k === mode);
  }
  renderFeedback();
}

function renderFeedback() {
  const listEl = document.getElementById('feedback-list');
  if (!listEl) return;
  const rows = feedbackCache.filter(r => {
    if (feedbackFilter === 'open') return r.status === 'open';
    if (feedbackFilter === 'resolved') return r.status !== 'open';
    return true;
  });
  listEl.innerHTML = rows.length ? rows.map(r => {
    const target = [r.integration, r.tool].filter(Boolean).join(':') || 'general';
    const isOpen = r.status === 'open';
    return `
      <div class="card" style="margin-bottom:10px;">
        <div class="meta">
          <span class="tag ${isOpen ? 'escalate' : 'allow'}">${escHtml(r.category || 'other')}</span>
          <code>${escHtml(target)}</code>
          <span>${escHtml(r.agent_id || '')}</span>
          <span class="tag cap">${escHtml(r.status || 'open')}</span>
        </div>
        <div style="font-size:13.5px;margin:6px 0;">${escHtml(r.issue || '')}</div>
        ${r.intent ? `<div style="font-size:12px;color:var(--subtle);margin-bottom:4px;"><strong>Intent:</strong> ${escHtml(r.intent)}</div>` : ''}
        ${r.suggestion ? `<div style="font-size:12px;color:var(--muted);margin-bottom:6px;"><strong>Suggestion:</strong> ${escHtml(r.suggestion)}</div>` : ''}
        ${r.resolution_note ? `<div style="font-size:12px;color:var(--subtle);margin-bottom:6px;"><strong>Note:</strong> ${escHtml(r.resolution_note)}</div>` : ''}
        <div class="row" style="gap:8px;margin-top:6px;">
          ${isOpen
            ? `<button class="approve" onclick="resolveFeedback('${escHtml(r.id)}','resolved')">Resolve</button>
               <button class="subtle" onclick="resolveFeedback('${escHtml(r.id)}','dismissed')">Dismiss</button>`
            : `<button class="subtle" onclick="resolveFeedback('${escHtml(r.id)}','open')">Reopen</button>`}
        </div>
      </div>`;
  }).join('') : '<div class="empty">No matching feedback entries.</div>';

  const telEl = document.getElementById('telemetry-summary-list');
  if (!telEl) return;
  const misses = telemetrySummaryCache.top_search_misses || [];
  const errs = telemetrySummaryCache.top_errors || [];
  const gblocks = telemetrySummaryCache.top_guard_blocks || [];
  if (!misses.length && !errs.length && !gblocks.length) {
    telEl.innerHTML = '<div class="empty">No search misses, tool errors, or Local Guard blocks yet.</div>';
    return;
  }
  const parts = [];
  if (misses.length) {
    parts.push('<div style="margin-bottom:10px;"><div style="font-size:12px;color:var(--subtle);margin-bottom:6px;">Zero-hit searches</div>'
      + misses.map(m => `<div class="meta" style="margin-bottom:4px;"><code>${escHtml(m.query)}</code><span>${escHtml(m.integration)}</span><span class="tag escalate">${m.count}x</span>${m.sample_intent ? `<span style="color:var(--subtle);font-size:12px;">${escHtml(m.sample_intent)}</span>` : ''}</div>`).join('')
      + '</div>');
  }
  if (errs.length) {
    parts.push('<div style="margin-bottom:10px;"><div style="font-size:12px;color:var(--subtle);margin-bottom:6px;">Tool &amp; execute errors</div>'
      + errs.map(e => `<div class="meta" style="margin-bottom:4px;"><code>${escHtml(e.integration)}:${escHtml(e.tool)}</code><span class="tag deny">${e.count}x</span>${e.sample_error ? `<span style="color:var(--subtle);font-size:12px;">${escHtml(e.sample_error)}</span>` : ''}</div>`).join('')
      + '</div>');
  }
  if (gblocks.length) {
    parts.push('<div><div style="font-size:12px;color:var(--subtle);margin-bottom:6px;">Forwarded Local Guard blocks</div>'
      + gblocks.map(g => `<div class="meta" style="margin-bottom:4px;"><code>${escHtml(g.tool)}</code><span class="tag escalate">${g.count}x</span>${g.sample_reason ? `<span style="color:var(--subtle);font-size:12px;">${escHtml(g.sample_reason)}</span>` : ''}</div>`).join('')
      + '</div>');
  }
  telEl.innerHTML = parts.join('');
}

async function resolveFeedback(id, status) {
  try {
    await api('/admin/api/feedback/' + encodeURIComponent(id) + '/resolve', {
      method: 'POST',
      body: JSON.stringify({ status }),
    });
    await refreshAll();
  } catch (err) {
    get('notice').textContent = 'Could not update feedback: ' + err.message;
  }
}

async function runPatternsDigest() {
  const btn = document.getElementById('run-digest-btn');
  const msg = document.getElementById('feedback-digest-msg');
  const wrap = document.getElementById('feedback-digest-wrap');
  const list = document.getElementById('feedback-digest-list');
  if (btn) btn.disabled = true;
  if (msg) msg.textContent = 'Synthesizing patterns...';
  try {
    const res = await api('/admin/api/feedback/digest', {
      method: 'POST',
      body: JSON.stringify({ days: 14, use_llm: true }),
    });
    const d = res.digest || {};
    const patterns = d.patterns || [];
    if (msg) msg.textContent = `${patterns.length} pattern(s) · ${d.provider || 'deterministic'}${d.model ? ' (' + d.model + ')' : ''}`;
    if (wrap) wrap.hidden = false;
    if (list) {
      list.innerHTML = patterns.length ? `<div class="grid2">` + patterns.map(p => `
        <div class="card">
          <div class="meta">
            <span class="tag ${p.severity === 'high' ? 'deny' : (p.severity === 'medium' ? 'escalate' : 'cap')}">${escHtml(p.severity || 'medium')}</span>
            <code>${escHtml(p.integration || 'general')}</code>
            <span>${escHtml(p.count || 1)} event(s)</span>
          </div>
          <strong style="display:block;margin:6px 0 4px 0;">${escHtml(p.title || '')}</strong>
          <div style="font-size:12.5px;color:var(--muted);margin-bottom:6px;">${escHtml(p.root_cause || '')}</div>
          <div style="font-size:12.5px;"><strong>Fix:</strong> ${escHtml(p.recommended_fix || '')}</div>
        </div>`).join('') + `</div>` : '<div class="empty">No actionable friction patterns detected in the last 14 days.</div>';
    }
  } catch (err) {
    if (msg) msg.textContent = 'Digest failed: ' + err.message;
  } finally {
    if (btn) btn.disabled = false;
  }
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

function openCronMandateEditor(btn, mandateId) {
  const id = btn.dataset.agentId;
  editingAgentId = null;
  editingCronAgentId = id;
  if (mandateId) {
    const existing = cronMandatesCache.find(m => m.id === mandateId);
    editingCronDraft = existing ? Object.assign({}, existing) : { job_id: '', name: '', allowed_tools: [], max_writes_per_run: 25, instruction: '', enabled: true };
  } else {
    editingCronDraft = { job_id: '', name: '', allowed_tools: [], max_writes_per_run: 25, instruction: '', enabled: true };
  }
  renderAgents();
}

function closeCronMandateEditor() {
  editingCronAgentId = null;
  editingCronDraft = null;
  lastAgentsDigest = '';
  renderAgents();
}

async function saveCronMandate(btn) {
  const id = btn.dataset.agentId;
  const msgEl = document.getElementById('cron-mandate-msg');
  const jobId = (document.getElementById('cm-job-id')?.value || '').trim();
  const name = (document.getElementById('cm-name')?.value || '').trim();
  const toolsRaw = (document.getElementById('cm-tools')?.value || '').trim();
  const maxWrites = parseInt(document.getElementById('cm-max')?.value || '25', 10) || 25;
  const instruction = (document.getElementById('cm-instr')?.value || '').trim();
  const enabled = !!document.getElementById('cm-enabled')?.checked;
  if (!jobId || !toolsRaw || !instruction) {
    if (msgEl) msgEl.textContent = 'Job ID, allowed tools, and standing instruction are all required.';
    return;
  }
  const allowedTools = toolsRaw.split(/[\\n,]+/).map(s => s.trim()).filter(Boolean);
  if (msgEl) msgEl.textContent = 'Sealing cron mandate with Passkey...';
  try {
    await api(`/admin/api/agents/${encodeURIComponent(id)}/cron-mandates`, {
      method: 'POST',
      body: JSON.stringify({
        job_id: jobId,
        name: name || jobId,
        allowed_tools: allowedTools,
        max_writes_per_run: maxWrites,
        instruction,
        enabled,
      }),
    });
    editingCronAgentId = null;
    editingCronDraft = null;
    lastAgentsDigest = '';
    await refreshAll();
  } catch (err) {
    if (msgEl) msgEl.textContent = 'Error: ' + err.message;
  }
}

async function deleteCronMandate(btn) {
  const mid = btn.dataset.mandateId;
  const label = btn.dataset.mandateLabel || mid;
  if (!confirm(`Revoke standing cron mandate "${label}"?`)) return;
  const msgEl = document.getElementById('owner-lock-msg');
  if (msgEl) msgEl.textContent = `Revoking cron mandate ${label}...`;
  try {
    await api(`/admin/api/cron-mandates/${encodeURIComponent(mid)}/delete`, {
      method: 'POST',
      body: '{}',
    });
    if (msgEl) msgEl.textContent = `Revoked cron mandate ${label}.`;
    lastAgentsDigest = '';
    await refreshAll();
  } catch (err) {
    if (msgEl) msgEl.textContent = 'Error: ' + err.message;
  }
}

async function api(path, opts = {}) {
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  if (token) headers['Authorization'] = 'Bearer ' + token;
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 428) {
    const body = await res.json();
    if (body && body.decision === 'owner_touchid_required' && body.challenge) {
      const credIds = body.passkey_credential_ids || ownerKeysState.passkey_credential_ids || [];
      if (!credIds.length) {
        throw Object.assign(new Error('Owner Policy Lock requires Touch ID — enroll a Browser Passkey at http://localhost:8787 or use `agent-signet admin-policy` in terminal.'), {status: 428});
      }
      const webauthn = await signOwnerChallengeWithPasskey(body.challenge, credIds);
      const parsedBody = opts.body ? JSON.parse(opts.body) : {};
      const retryBody = Object.assign({}, parsedBody, {
        owner_challenge_id: body.challenge.challenge_id,
        owner_webauthn: webauthn,
      });
      const retryRes = await fetch(path, Object.assign({}, opts, { headers, body: JSON.stringify(retryBody) }));
      if (!retryRes.ok) throw Object.assign(new Error(retryRes.status + ' ' + await retryRes.text()), {status: retryRes.status});
      return retryRes.json();
    }
    throw Object.assign(new Error('428 ' + JSON.stringify(body)), {status: 428});
  }
  if (!res.ok) throw Object.assign(new Error(res.status + ' ' + await res.text()), {status:res.status});
  return res.json();
}

const _ESC_MAP = {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'};
function escHtml(s) {
  return String(s).replace(/[&<>"']/g, c => _ESC_MAP[c]);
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
    lastSavedUpstreamTargets.oauth = `${payload.integration_id}/${payload.instance_id}`;
    const obtn = document.getElementById('oa-bulk-btn');
    if (obtn) obtn.classList.add('hidden');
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
    lastSavedUpstreamTargets.token = `${integ}/${inst}`;
    msg.textContent = `Encrypted '${acctId}' into Vault and wired mcp:${integ}/${inst}.`;
    const tbtn = document.getElementById('tk-bulk-btn');
    if (tbtn) {
      tbtn.textContent = `Grant mcp:${integ}/${inst} to agents →`;
      tbtn.classList.remove('hidden');
    }
    await refreshAll();
  } catch (err) {
    msg.textContent = 'Error: ' + err.message;
  }
}

window.addEventListener('message', (ev) => {
  if (ev.origin === location.origin && ev.data && ev.data.type === 'signet-oauth-complete') {
    document.getElementById('oa-msg').textContent = ev.data.ok
      ? 'OAuth connected and encrypted into Vault.'
      : 'OAuth flow did not complete.';
    const obtn = document.getElementById('oa-bulk-btn');
    if (obtn && ev.data.ok && lastSavedUpstreamTargets.oauth) {
      obtn.textContent = `Grant mcp:${lastSavedUpstreamTargets.oauth} to agents →`;
      obtn.classList.remove('hidden');
    }
    refreshAll();
  }
});


function labelFor(value) {
  const words = String(value).replaceAll('_', ' ').replaceAll('-', ' ').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function approvalCard(e) {
  const args = Object.entries(e.tool_args || {});
  const title = labelFor(String(e.tool_uri).split(':').pop()) || 'Review request';
  const reason = e.judge_reason === `Tool '${e.tool_uri}' requires explicit human confirmation by policy.`
    ? 'Your policy requires approval for this action.' : e.judge_reason;
  return `
    <article class="card pending">
      <div class="request">
        <div><h3>${escHtml(title)}</h3><code>${escHtml(e.tool_uri)}</code></div>
        <div class="owner">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">
            <circle cx="12" cy="12" r="9"/><path d="M8 16l8-8M8 8h8v8"/>
          </svg>
          ${escHtml(e.agent_id)}
        </div>
      </div>
      ${args.length ? `<dl>${args.map(([key, value]) => `
        <dt>${escHtml(labelFor(key) || key)}</dt>
        <dd>${typeof value === 'string' && value.trim()
          ? escHtml(value)
          : `<code>${escHtml(JSON.stringify(value, null, 2))}</code>`}</dd>`).join('')}</dl>` : ''}
      <div class="request-note">
        ${e.user_summary ? `<p><span>Instruction</span><bdi>${escHtml(e.user_summary)}</bdi></p>` : ''}
        <p><span>Reason</span><bdi>${escHtml(reason)}</bdi></p>
      </div>
      <details>
        <summary>Request details</summary>
        <code>${escHtml(e.id)}</code>
        ${reason !== e.judge_reason ? `<p>${escHtml(e.judge_reason)}</p>` : ''}
        <pre>${escHtml(JSON.stringify(e.tool_args, null, 2))}</pre>
      </details>
      <div class="row decisions" data-request="${escHtml(e.id)}">
        <button class="approve" onclick="resolveEsc(this, true)">Approve</button>
        <button class="deny" onclick="resolveEsc(this, false)">Deny</button>
      </div>
    </article>`;
}

function renderApprovals(requests) {
  const n = requests.length;
  get('queue-count').textContent = n;
  get('queue-count').hidden = !n;
  get('clear').hidden = n > 0;
  get('pending-summary').hidden = !n;
  get('pending-summary').textContent = n === 1 ? '1 request needs your review' : `${n} requests need your review`;
  get('escalations-list').innerHTML = requests.map(approvalCard).join('');
}

async function resolveEsc(button, approve) {
  const row = button.closest('[data-request]');
  const id = row.dataset.request;
  const buttons = row.querySelectorAll('button');
  buttons.forEach(b => b.disabled = true);
  try {
    await api(`/admin/api/escalations/${encodeURIComponent(id)}/${approve ? 'approve' : 'deny'}`, { method: 'POST', body: '{}' });
    if (row.isConnected) button.textContent = approve ? 'Approved' : 'Denied';
    await refreshAll();
  } catch (err) {
    get('notice').textContent = 'Could not confirm the decision. Refresh to check the request.';
    buttons.forEach(b => b.disabled = false);
  }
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

function formatStorageDeletePrefixes(prefixes) {
  if (!Array.isArray(prefixes) || !prefixes.length) return '';
  return prefixes
    .map(p => (typeof p === 'string' ? p : (p && p.bucket ? `${p.bucket}/${p.prefix || ''}` : '')))
    .filter(Boolean)
    .join(', ');
}

function findGrantIndex(list, integration, instance) {
  const exact = `${integration}/${instance}`;
  return list.findIndex(g =>
    (g.integration === integration && (g.instance || '*') === instance) ||
    (!g.integration && g.upstream === exact)
  );
}

function toggleBulkGrantPanel(forceOpen) {
  const next = typeof forceOpen === 'boolean' ? forceOpen : !bulkGrantOpen;
  if (!next) {
    closeBulkGrantPanel();
    return;
  }
  bulkGrantOpen = true;
  editingAgentId = null;
  editingCronAgentId = null;
  const panel = document.getElementById('bulk-grant-panel');
  if (panel) panel.hidden = false;
  const msg = document.getElementById('bg-msg');
  if (msg) msg.textContent = '';
  syncBulkGrantModeTabs();
  renderBulkGrantLists();
}

function closeBulkGrantPanel() {
  bulkGrantOpen = false;
  bulkAgentFilter = '';
  bulkAccountFilter = '';
  const af = document.getElementById('bg-agent-filter');
  const uf = document.getElementById('bg-account-filter');
  if (af) af.value = '';
  if (uf) uf.value = '';
  const panel = document.getElementById('bulk-grant-panel');
  if (panel) panel.hidden = true;
  const msg = document.getElementById('bg-msg');
  if (msg) msg.textContent = '';
}

function openBulkGrantForTarget(upstreamKey) {
  const clean = String(upstreamKey || '').trim();
  if (!clean) return;
  bulkGrantMode = 'grant';
  bulkSelectedAccounts = new Set([clean]);
  bulkSelectedAgents = new Set();
  bulkAgentFilter = '';
  bulkAccountFilter = '';
  const af = document.getElementById('bg-agent-filter');
  const uf = document.getElementById('bg-account-filter');
  if (af) af.value = '';
  if (uf) uf.value = '';
  if (location.hash !== '#agents') location.hash = '#agents';
  toggleBulkGrantPanel(true);
  const panel = document.getElementById('bulk-grant-panel');
  if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function openBulkGrantForSaved(kind) {
  const key = lastSavedUpstreamTargets[kind];
  if (key) openBulkGrantForTarget(key);
}

function syncBulkGrantModeTabs() {
  const gTab = document.getElementById('bg-mode-grant');
  const rTab = document.getElementById('bg-mode-revoke');
  const neededBtn = document.getElementById('bg-agents-needed-btn');
  if (gTab) {
    gTab.classList.toggle('active', bulkGrantMode === 'grant');
    gTab.setAttribute('aria-selected', String(bulkGrantMode === 'grant'));
  }
  if (rTab) {
    rTab.classList.toggle('active', bulkGrantMode === 'revoke');
    rTab.setAttribute('aria-selected', String(bulkGrantMode === 'revoke'));
  }
  if (neededBtn) {
    neededBtn.textContent = bulkGrantMode === 'grant' ? 'Missing' : 'Has selected';
  }
}

function setBulkGrantMode(mode) {
  bulkGrantMode = mode === 'revoke' ? 'revoke' : 'grant';
  const msg = document.getElementById('bg-msg');
  if (msg) msg.textContent = '';
  syncBulkGrantModeTabs();
  renderBulkGrantLists();
}

function onBulkAgentFilter(el) {
  bulkAgentFilter = (el.value || '').trim().toLowerCase();
  renderBulkGrantLists();
}

function onBulkAccountFilter(el) {
  bulkAccountFilter = (el.value || '').trim().toLowerCase();
  renderBulkGrantLists();
}

function agentGrantKeySet(agent) {
  return new Set((agent.grants || []).map(g => grantKey(g)));
}

function bulkAgentDeltaCount(agent, selectedAccountKeys) {
  if (!selectedAccountKeys.length) return 0;
  const have = agentGrantKeySet(agent);
  let delta = 0;
  for (const key of selectedAccountKeys) {
    if (bulkGrantMode === 'grant' && !have.has(key)) delta += 1;
    if (bulkGrantMode === 'revoke' && have.has(key)) delta += 1;
  }
  return delta;
}

function visibleBulkAgents() {
  return agentsCache.filter(a => {
    if (!a.active) return false;
    if (!bulkAgentFilter) return true;
    const hay = `${a.id} ${a.name || ''} ${a.description || ''}`.toLowerCase();
    return hay.includes(bulkAgentFilter);
  });
}

function visibleBulkUpstreams() {
  return upstreamsCache.filter(u => {
    if (!bulkAccountFilter) return true;
    const hay = `${u.id} ${u.integration_id} ${u.instance_id} ${u.description || ''}`.toLowerCase();
    return hay.includes(bulkAccountFilter);
  });
}

function toggleBulkAgent(cb) {
  const id = cb.dataset.agentId;
  if (!id) return;
  if (cb.checked) bulkSelectedAgents.add(id);
  else bulkSelectedAgents.delete(id);
  renderBulkGrantLists();
}

function toggleBulkAccount(cb) {
  const key = cb.dataset.upstreamKey;
  if (!key) return;
  if (cb.checked) bulkSelectedAccounts.add(key);
  else bulkSelectedAccounts.delete(key);
  renderBulkGrantLists();
}

function bulkSelectAgents(mode) {
  const msg = document.getElementById('bg-msg');
  if (msg) msg.textContent = '';
  const vis = visibleBulkAgents();
  if (mode === 'all') {
    for (const a of vis) bulkSelectedAgents.add(a.id);
  } else if (mode === 'none') {
    for (const a of vis) bulkSelectedAgents.delete(a.id);
  } else if (mode === 'needed') {
    const keys = Array.from(bulkSelectedAccounts);
    if (!keys.length) {
      if (msg) msg.textContent = 'Select one or more accounts first.';
      return;
    }
    bulkSelectedAgents.clear();
    for (const a of vis) {
      if (bulkAgentDeltaCount(a, keys) > 0) bulkSelectedAgents.add(a.id);
    }
  }
  renderBulkGrantLists();
}

function bulkSelectAccounts(mode) {
  const msg = document.getElementById('bg-msg');
  if (msg) msg.textContent = '';
  const vis = visibleBulkUpstreams();
  if (mode === 'all') {
    for (const u of vis) bulkSelectedAccounts.add(`${u.integration_id}/${u.instance_id}`);
  } else if (mode === 'none') {
    for (const u of vis) bulkSelectedAccounts.delete(`${u.integration_id}/${u.instance_id}`);
  }
  renderBulkGrantLists();
}

function renderBulkGrantLists() {
  if (!bulkGrantOpen) return;
  const activeAgents = agentsCache.filter(a => a.active);
  const activeIds = new Set(activeAgents.map(a => a.id));
  for (const id of Array.from(bulkSelectedAgents)) {
    if (!activeIds.has(id)) bulkSelectedAgents.delete(id);
  }
  const knownKeys = new Set(upstreamsCache.map(u => `${u.integration_id}/${u.instance_id}`));
  for (const key of Array.from(bulkSelectedAccounts)) {
    if (!knownKeys.has(key)) bulkSelectedAccounts.delete(key);
  }

  const visAgents = visibleBulkAgents();
  const visUpstreams = visibleBulkUpstreams();
  const selectedKeys = Array.from(bulkSelectedAccounts);
  const isRevoke = bulkGrantMode === 'revoke';

  const allAgentsBtn = document.getElementById('bg-agents-all-btn');
  if (allAgentsBtn) allAgentsBtn.textContent = bulkAgentFilter ? 'All visible' : 'All';
  const allAccountsBtn = document.getElementById('bg-accounts-all-btn');
  if (allAccountsBtn) allAccountsBtn.textContent = bulkAccountFilter ? 'All visible' : 'All';

  const aCountEl = document.getElementById('bg-agents-count');
  if (aCountEl) aCountEl.textContent = `${bulkSelectedAgents.size} of ${activeAgents.length}`;
  const uCountEl = document.getElementById('bg-accounts-count');
  if (uCountEl) uCountEl.textContent = `${bulkSelectedAccounts.size} of ${upstreamsCache.length}`;

  const aListEl = document.getElementById('bg-agents-list');
  if (aListEl) {
    aListEl.innerHTML = visAgents.length ? visAgents.map(a => {
      const checked = bulkSelectedAgents.has(a.id);
      const delta = bulkAgentDeltaCount(a, selectedKeys);
      let badge = '';
      if (selectedKeys.length) {
        if (!isRevoke) {
          badge = delta > 0
            ? `<span class="tag allow">+${delta}</span>`
            : `<span class="tag">has all</span>`;
        } else {
          badge = delta > 0
            ? `<span class="tag deny">-${delta}</span>`
            : `<span class="tag">none</span>`;
        }
      } else {
        const total = (a.grants || []).length;
        badge = `<span class="tag">${total}</span>`;
      }
      return `
        <label class="bulk-row${checked ? ' checked' : ''}${checked && isRevoke ? ' revoke-mode' : ''}">
          <span class="bulk-row-main">
            <input type="checkbox" data-agent-id="${escHtml(a.id)}" ${checked ? 'checked' : ''} onchange="toggleBulkAgent(this)" />
            <span class="bulk-row-text">
              <strong style="font-size:13.5px;">${escHtml(a.id)}</strong>
              ${a.name && a.name !== a.id ? `<span class="bulk-row-sub">${escHtml(a.name)}</span>` : ''}
            </span>
          </span>
          ${badge}
        </label>`;
    }).join('') : '<div class="empty">No matching active agents.</div>';
  }

  const coverageByKey = {};
  for (const a of activeAgents) {
    for (const k of agentGrantKeySet(a)) {
      coverageByKey[k] = (coverageByKey[k] || 0) + 1;
    }
  }

  const uListEl = document.getElementById('bg-accounts-list');
  if (uListEl) {
    uListEl.innerHTML = visUpstreams.length ? visUpstreams.map(u => {
      const key = `${u.integration_id}/${u.instance_id}`;
      const checked = bulkSelectedAccounts.has(key);
      const cov = coverageByKey[key] || 0;
      return `
        <label class="bulk-row${checked ? ' checked' : ''}${checked && isRevoke ? ' revoke-mode' : ''}">
          <span class="bulk-row-main">
            <input type="checkbox" data-upstream-key="${escHtml(key)}" ${checked ? 'checked' : ''} onchange="toggleBulkAccount(this)" />
            <span class="bulk-row-text">
              <span class="grant-item-id">mcp:${escHtml(key)}</span>
              ${u.description ? `<span class="bulk-row-sub">${escHtml(u.description)}</span>` : ''}
            </span>
          </span>
          <span class="tag">${cov}/${activeAgents.length}</span>
        </label>`;
    }).join('') : '<div class="empty">No matching Vault accounts.</div>';
  }

  let willChange = 0;
  let alreadyDone = 0;
  for (const a of activeAgents) {
    if (!bulkSelectedAgents.has(a.id)) continue;
    if (bulkAgentDeltaCount(a, selectedKeys) > 0) willChange += 1;
    else alreadyDone += 1;
  }

  const applyBtn = document.getElementById('bg-apply-btn');
  const sumEl = document.getElementById('bg-summary');
  if (applyBtn) {
    applyBtn.classList.toggle('approve', !isRevoke);
    applyBtn.classList.toggle('deny-solid', isRevoke);
    if (!bulkSelectedAgents.size || !selectedKeys.length) {
      applyBtn.disabled = true;
      applyBtn.textContent = 'Select agents and accounts';
    } else if (!willChange) {
      applyBtn.disabled = true;
      applyBtn.textContent = isRevoke ? 'Nothing to revoke' : 'Already granted';
    } else {
      applyBtn.disabled = false;
      const acctWord = selectedKeys.length === 1 ? 'account' : 'accounts';
      const agWord = willChange === 1 ? 'agent' : 'agents';
      applyBtn.textContent = isRevoke
        ? `Revoke ${selectedKeys.length} ${acctWord} from ${willChange} ${agWord}`
        : `Grant ${selectedKeys.length} ${acctWord} to ${willChange} ${agWord}`;
    }
  }
  if (sumEl) {
    const notes = [];
    if (willChange && alreadyDone) {
      notes.push(isRevoke ? `${alreadyDone} already without` : `${alreadyDone} already granted`);
    }
    if (willChange && ownerKeysState.owner_policy_lock_active) {
      notes.push('1 Touch ID confirmation');
    }
    sumEl.textContent = notes.join(' · ');
  }
}

async function applyBulkGrants() {
  const applyBtn = document.getElementById('bg-apply-btn');
  const msgEl = document.getElementById('bg-msg');
  const lockMsg = document.getElementById('owner-lock-msg');
  const agentIds = Array.from(bulkSelectedAgents);
  const grants = Array.from(bulkSelectedAccounts).map(key => {
    const idx = key.indexOf('/');
    return idx === -1
      ? { integration: key, instance: '*' }
      : { integration: key.slice(0, idx), instance: key.slice(idx + 1) || '*' };
  });
  if (!agentIds.length || !grants.length) return;
  if (applyBtn) applyBtn.disabled = true;
  if (msgEl) msgEl.textContent = ownerKeysState.owner_policy_lock_active ? 'Waiting for Touch ID...' : 'Applying...';
  try {
    const res = await api('/admin/api/agents/bulk-grants', {
      method: 'POST',
      body: JSON.stringify({
        action: bulkGrantMode,
        agent_ids: agentIds,
        grants,
      }),
    });
    const updated = res.agents || [];
    const now = Date.now();
    for (const ua of updated) {
      const idx = agentsCache.findIndex(a => a.id === ua.id);
      if (idx !== -1) agentsCache[idx] = ua;
      lastBulkSavedIds[ua.id] = { count: (ua.grants || []).length, at: now };
    }
    const updCount = (res.updated_ids || []).length;
    const unchCount = (res.unchanged_ids || []).length;
    const verb = bulkGrantMode === 'revoke' ? 'Revoked' : 'Granted';
    const acctWord = grants.length === 1 ? 'account' : 'accounts';
    const agWord = updCount === 1 ? 'agent' : 'agents';
    const suffix = unchCount ? ` (${unchCount} unchanged)` : '';
    if (lockMsg) {
      lockMsg.textContent = updCount
        ? `${verb} ${grants.length} ${acctWord} across ${updCount} ${agWord}${suffix}.`
        : 'No changes needed — selected agents already matched.';
    }
    bulkSelectedAgents.clear();
    bulkSelectedAccounts.clear();
    closeBulkGrantPanel();
    lastAgentsDigest = '';
    renderAgents();
    await refreshAll();
  } catch (err) {
    if (msgEl) msgEl.textContent = 'Error: ' + err.message;
    renderBulkGrantLists();
  }
}

function openGrantEditor(btn) {
  const id = btn.dataset.agentId;
  const agent = agentsCache.find(a => a.id === id);
  if (!agent) return;
  if (bulkGrantOpen) closeBulkGrantPanel();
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

let _grantFilterTimer = null;
function onGrantFilter(el) {
  grantFilterText = (el.value || '').trim().toLowerCase();
  if (_grantFilterTimer) clearTimeout(_grantFilterTimer);
  _grantFilterTimer = setTimeout(() => { _grantFilterTimer = null; renderGrantEditorGrid(); }, 50);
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
  const delPrefixesEl = document.getElementById('gc-storage-del-prefixes');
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
  const delPrefixes = (delPrefixesEl?.value || '').split(',').map(s => s.trim()).filter(Boolean);
  if (delPrefixes.length) grant.judged_storage_delete_prefixes = delPrefixes;

  const key = grantKey(grant);
  const existingIdx = editingDraft.findIndex(g => grantKey(g) === key);
  if (existingIdx !== -1) editingDraft[existingIdx] = grant;
  else editingDraft.push(grant);

  if (integEl) integEl.value = '';
  if (instEl) instEl.value = '*';
  if (hardEl) hardEl.value = '';
  if (policyEl) policyEl.value = '';
  if (delPrefixesEl) delPrefixesEl.value = '';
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
    if (g?.judged_storage_delete_prefixes?.length) extraTags.push(`<span class="tag cap">judged_storage_delete: ${escHtml(formatStorageDeletePrefixes(g.judged_storage_delete_prefixes))}</span>`);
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
    if (g.judged_storage_delete_prefixes?.length) extraTags.push(`<span class="tag cap">judged_storage_delete: ${escHtml(formatStorageDeletePrefixes(g.judged_storage_delete_prefixes))}</span>`);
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
    const isEditingCron = editingCronAgentId === a.id;
    const grants = a.grants || [];
    const savedRecently =
      (lastSavedAgent && lastSavedAgent.id === a.id && (Date.now() - lastSavedAgent.at) < 12000) ||
      (lastBulkSavedIds[a.id] && (Date.now() - lastBulkSavedIds[a.id].at) < 12000);
    const savedCount =
      (lastSavedAgent && lastSavedAgent.id === a.id && (Date.now() - lastSavedAgent.at) < 12000)
        ? lastSavedAgent.count
        : (lastBulkSavedIds[a.id] ? lastBulkSavedIds[a.id].count : grants.length);
    const customNotes = grants.filter(g => g.plain_english || g.hard_confirm?.length || g.deny?.length || g.allow?.length || g.judged_storage_delete_prefixes?.length);
    const agentMandates = cronMandatesCache.filter(m => m.agent_id === a.id);
    const cronDraft = isEditingCron ? (editingCronDraft || {}) : {};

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
          ${savedRecently ? `<span class="grant-saved">Saved (${savedCount})</span>` : ''}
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
            if (g.judged_storage_delete_prefixes?.length) parts.push(`<span class="tag cap">judged_storage_delete: ${escHtml(formatStorageDeletePrefixes(g.judged_storage_delete_prefixes))}</span>`);
            if (g.plain_english) parts.push(escHtml(g.plain_english));
            return `<div class="grant-note"><code>mcp:${escHtml(target)}</code> ${parts.join(' ')}</div>`;
          }).join('')}
          ${agentMandates.length ? `
            <div style="margin-top:10px;padding-top:8px;border-top:1px solid var(--border);">
              <div style="font-size:11.5px;color:var(--subtle);margin-bottom:6px;text-transform:uppercase;letter-spacing:0.06em;">Owner-Sealed Cron Mandates (${agentMandates.length})</div>
              ${agentMandates.map(m => {
                const stClass = m.seal_status === 'valid' ? 'allow' : (m.seal_status === 'invalid' ? 'deny' : 'escalate');
                const stLabel = m.seal_status === 'valid' ? (m.sealed ? 'passkey sealed' : 'active') : m.seal_status;
                return `
                  <div class="grant-note" style="display:flex;flex-direction:column;gap:4px;margin-bottom:6px;">
                    <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
                      <strong>${escHtml(m.name || m.job_id)}</strong>
                      <code>job:${escHtml(m.job_id)}</code>
                      <span class="tag ${stClass}">${escHtml(stLabel)}</span>
                      <span class="tag cap">max ${escHtml(String(m.max_writes_per_run))}/run</span>
                      <button class="subtle" style="padding:2px 8px;font-size:11px;" data-agent-id="${escHtml(a.id)}" onclick="openCronMandateEditor(this, '${escHtml(m.id)}')">Edit</button>
                      <button class="deny" style="padding:2px 8px;font-size:11px;" data-mandate-id="${escHtml(m.id)}" data-mandate-label="${escHtml(m.name || m.job_id)}" onclick="deleteCronMandate(this)">Revoke</button>
                    </div>
                    <div style="font-size:12px;color:var(--muted);">Tools: ${(m.allowed_tools || []).map(t => `<code>${escHtml(t)}</code>`).join(' ')}</div>
                    <div style="font-size:12px;color:var(--subtle);">${escHtml((m.instruction || '').slice(0, 220))}${(m.instruction || '').length > 220 ? '…' : ''}</div>
                  </div>
                `;
              }).join('')}
            </div>
          ` : ''}
          ${isEditingCron ? `
            <div class="grant-editor" id="cron-mandate-editor" style="margin-top:10px;">
              <div class="form-grid" style="margin-bottom:10px;">
                <div class="field"><label for="cm-job-id">Cron Job ID</label><input id="cm-job-id" placeholder="e.g. 848fa4709662" value="${escHtml(cronDraft.job_id || '')}" /></div>
                <div class="field"><label for="cm-name">Name</label><input id="cm-name" placeholder="Weekly FreeAgent Reconciliation" value="${escHtml(cronDraft.name || '')}" /></div>
                <div class="field"><label for="cm-max">Max writes per run</label><input id="cm-max" type="number" min="1" max="500" value="${escHtml(String(cronDraft.max_writes_per_run || 25))}" /></div>
                <div class="field" style="display:flex;align-items:center;gap:8px;padding-top:20px;"><input id="cm-enabled" type="checkbox" ${cronDraft.enabled !== false ? 'checked' : ''} style="width:auto;" /><label for="cm-enabled" style="margin:0;">Enabled</label></div>
              </div>
              <div class="field" style="margin-bottom:10px;">
                <label for="cm-tools">Allowed write tools (comma or newline separated — no catch-all wildcards)</label>
                <textarea id="cm-tools" rows="2" placeholder="freeagent/sable:create_bank_transaction_explanation, freeagent/sable:update_bank_transaction_explanation, freeagent/sable:add_bank_transaction_explanation_attachment">${escHtml((cronDraft.allowed_tools || []).join('\\n'))}</textarea>
              </div>
              <div class="field" style="margin-bottom:10px;">
                <label for="cm-instr">Owner-sealed standing instruction (fed directly to Alignment Judge)</label>
                <textarea id="cm-instr" rows="3" placeholder="Match bank transactions against verified Gmail/Supabase receipts and create/update FreeAgent explanations with PDF attachments. Never delete records or send emails.">${escHtml(cronDraft.instruction || '')}</textarea>
              </div>
              <div class="grant-actions">
                <button class="approve" data-agent-id="${escHtml(a.id)}" onclick="saveCronMandate(this)">Seal with Passkey</button>
                <button type="button" onclick="closeCronMandateEditor()">Cancel</button>
                <span id="cron-mandate-msg" class="empty"></span>
              </div>
            </div>
          ` : ''}
          ${a.active ? `
            <div class="row" style="margin-top:12px;flex-wrap:wrap;gap:8px;align-items:center;">
              <button data-agent-id="${escHtml(a.id)}" onclick="openGrantEditor(this)">Edit grants</button>
              <button class="subtle" data-agent-id="${escHtml(a.id)}" onclick="openCronMandateEditor(this)">+ Cron mandate</button>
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
              <input id="grant-filter-input" aria-label="Filter accounts" type="search" placeholder="Filter accounts (e.g. sentry, github, supabase)..." value="${escHtml(grantFilterText)}" oninput="onGrantFilter(this)" />
              <span id="grant-count" class="grant-count"></span>
              <button type="button" class="subtle" onclick="selectVisibleGrants(true)">Select all</button>
              <button type="button" class="subtle" onclick="selectVisibleGrants(false)">Clear</button>
            </div>
            <div id="grant-editor-grid" class="grant-grid"></div>
            <details class="grant-custom">
              <summary>Add custom or wildcard grant</summary>
              <div class="grant-custom-form">
                <div class="form-grid" style="margin-bottom:10px;">
                  <div class="field"><label for="gc-integ">Integration ID</label><input id="gc-integ" placeholder="sentry / github / *" /></div>
                  <div class="field"><label for="gc-inst">Instance slug</label><input id="gc-inst" placeholder="rack / personal / *" value="*" /></div>
                  <div class="field"><label for="gc-hard">Hard-confirm tools (optional)</label><input id="gc-hard" placeholder="delete_*, resolve_issue" /></div>
                  <div class="field"><label for="gc-storage-del-prefixes">Judged storage delete prefixes (optional, Supabase)</label><input id="gc-storage-del-prefixes" placeholder="bucket-name/staging/" /></div>
                  <div class="field"><label for="gc-policy">Policy note (optional)</label><input id="gc-policy" placeholder="Custom guidance for Alignment Judge" /></div>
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
  }).join('') : '<div class="empty">No agents connected.</div>';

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
  }).join('') : '<div class="empty">No peers registered.</div>';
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

  auditEl.innerHTML = rows.length ? rows.map(r => `
    <details class="audit-row">
      <summary>
        <span>${escHtml(r.agent_id)}</span>
        <code>${escHtml(r.tool_uri)}</code>
        <span class="tag ${escHtml(r.decision)}">${escHtml(r.decision)}</span>
      </summary>
      <p>${escHtml(r.reason)}</p>
      <small>${escHtml(r.event_type)} · ${escHtml(r.tier)} · ${escHtml(r.latency_ms)} ms</small>
    </details>`).join('') : '<div class="empty">No matching activity.</div>';
}

let refreshQueued = false;
let refreshInFlight = false;
let lastIntegrationsDigest = '';
let lastAuditDigest = '';
let lastEscalationsDigest = '';
let lastObsDigest = '';

async function refreshAll() {
  if (!token) return;
  if (refreshInFlight) {
    refreshQueued = true;
    return;
  }
  refreshInFlight = true;
  get('refresh').disabled = get('connect').disabled = true;
  get('notice').textContent = get('auth-error').textContent = '';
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
    const feedback = overview.feedback || { items: [], open_count: 0, telemetry_summary: {} };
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

    get('judge-state').textContent = [health.judge_provider, health.judge_model].filter(Boolean).join(' · ');
    get('vision-pill').textContent = health.vision_crosshair ? 'Vision crosshair ready' : 'Text only';

    document.getElementById('stat-accounts').textContent = health.accounts ?? '—';
    document.getElementById('stat-upstreams').textContent = health.upstreams ?? '—';
    document.getElementById('stat-peers').textContent = (health.peers != null) ? `${health.peers_online ?? 0} / ${health.peers}` : '—';
    document.getElementById('stat-agents').textContent = health.agents ?? '—';
    document.getElementById('stat-escalations').textContent = health.pending_escalations ?? 0;
    const statFb = document.getElementById('stat-feedback');
    if (statFb) statFb.textContent = health.open_feedback ?? (feedback.open_count || 0);
    const fbCountEl = document.getElementById('feedback-count');
    if (fbCountEl) {
      const openN = Number(health.open_feedback ?? feedback.open_count ?? 0);
      fbCountEl.textContent = openN > 0 ? String(openN) : '';
      fbCountEl.hidden = openN <= 0;
    }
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
      renderApprovals(escs.escalations);
    }

    const obsList = browserObs.observations || [];
    document.getElementById('browser-status').textContent = `${obsList.length} cached session(s)`;
    const obsDigest = JSON.stringify(obsList.map(o => [o.scope_key, o.page_id, o.url, o.element_count, o.has_screenshot, o.capture_sha256]));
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
      `).join('') + `</div>` : '<div class="empty">No active sessions.</div>';
    }

    agentsCache = agents.agents || [];
    cronMandatesCache = (overview.cron_mandates && overview.cron_mandates.mandates) || [];
    upstreamsCache = upstreams.upstreams || [];
    peersCache = peers.peers || [];
    const peersDigest = JSON.stringify([
      peersCache.map(p => [p.id, p.name, p.status, p.online, p.enabled, p.callable, p.endpoint_url, p.traits, p.tools_count, p.allowed_agents]),
      agentsCache.map(a => [a.id, a.active]),
      peerProbeMsg,
    ]);
    if (peersDigest !== lastPeersDigest) {
      lastPeersDigest = peersDigest;
      renderPeers();
    }
    if (!editingAgentId && !editingCronAgentId) {
      const savedActive = lastSavedAgent && (Date.now() - lastSavedAgent.at) < 12000 ? `${lastSavedAgent.id}:${lastSavedAgent.count}` : '';
      const bulkSavedActive = Object.entries(lastBulkSavedIds).filter(([, v]) => (Date.now() - v.at) < 12000).map(([k, v]) => `${k}:${v.count}`).join(',');
      const digest = JSON.stringify([agentsCache, cronMandatesCache, upstreamsCache.map(u => [u.id, u.description || '']), savedActive, bulkSavedActive]);
      if (digest !== lastAgentsDigest) {
        lastAgentsDigest = digest;
        renderAgents();
      }
    }
    if (bulkGrantOpen) renderBulkGrantLists();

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
            <div style="font-size:12px;color:var(--subtle);display:flex;flex-wrap:wrap;gap:6px;align-items:center;"><span>Active instances:</span> ${insts.length ? insts.map(u => `<button type="button" class="inst-chip" data-upstream-key="${escHtml(u.id)}" onclick="openBulkGrantForTarget(this.dataset.upstreamKey)" title="Bulk grant mcp:${escHtml(u.id)} to agents">${escHtml(u.id)}</button>`).join('') : '<span>none yet</span>'}</div>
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

    const fbItems = feedback.items || [];
    const telSum = feedback.telemetry_summary || {};
    const fbDigest = JSON.stringify([fbItems.map(r => [r.id, r.status, r.resolution_note]), telSum]);
    if (fbDigest !== lastFeedbackDigest) {
      lastFeedbackDigest = fbDigest;
      feedbackCache = fbItems;
      telemetrySummaryCache = telSum;
      renderFeedback();
    }

    if (!connected) {
      localStorage.setItem(tokenKey, token);
      tokenInput.value = '';
      connected = true;
      get('gate').hidden = true;
      get('workspace').hidden = false;
      showSection();
    }
    get('status-pill').textContent = 'Connected';
    get('status-pill').classList.remove('stale');
  } catch (err) {
    if (!connected || err.status === 401 || err.status === 403) {
      if (connected) {
        localStorage.removeItem(tokenKey);
        location.reload();
        return;
      }
      token = '';
      if (err.status === 401 || err.status === 403) localStorage.removeItem(tokenKey);
      get('auth-error').textContent = err.status === 401 || err.status === 403
        ? 'Check your admin token and try again.' : 'Could not connect. Check that the hub is running.';
    } else {
      get('status-pill').textContent = 'Reconnecting';
      get('status-pill').classList.add('stale');
      get('notice').textContent = 'The hub could not refresh. You’re seeing the last update.';
    }
  } finally {
    refreshInFlight = false;
    get('refresh').disabled = get('connect').disabled = false;
    if (refreshQueued) {
      refreshQueued = false;
      refreshAll();
    }
  }
}

function refreshVisible() {
  if (!document.hidden && token) refreshAll();
}
refreshVisible();
document.addEventListener('visibilitychange', refreshVisible);
setInterval(refreshVisible, 10000);
</script>
</body>
</html>
"""
