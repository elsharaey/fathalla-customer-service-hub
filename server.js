require("dotenv").config();
const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const TOKEN_FILE = path.join(__dirname, "tokens.enc");
const SCOPES = [
  "Desk.tickets.READ",
  "Desk.basic.READ",
  "Desk.organization.READ",
  "Desk.search.READ"
].join(",");

app.use(express.json());
app.use(session({
  name: "fathalla.sid",
  secret: process.env.SESSION_SECRET || "local-development-only-change-this",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 30 * 60 * 1000
  }
}));
app.use(express.static(path.join(__dirname, "public")));

function configCheck() {
  const required = ["ZOHO_CLIENT_ID", "ZOHO_CLIENT_SECRET", "ZOHO_REDIRECT_URI", "TOKEN_ENCRYPTION_KEY"];
  const missing = required.filter(k => !process.env[k]);
  if (missing.length) throw new Error("Missing environment settings: " + missing.join(", "));
  if (!/^[a-fA-F0-9]{64}$/.test(process.env.TOKEN_ENCRYPTION_KEY)) {
    throw new Error("TOKEN_ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes).");
  }
}

function encrypt(value) {
  const key = Buffer.from(process.env.TOKEN_ENCRYPTION_KEY, "hex");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const body = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  fs.writeFileSync(TOKEN_FILE, Buffer.concat([iv, tag, body]), { mode: 0o600 });
}
function decrypt() {
  if (!fs.existsSync(TOKEN_FILE)) return null;
  const raw = fs.readFileSync(TOKEN_FILE);
  const iv = raw.subarray(0, 12), tag = raw.subarray(12, 28), body = raw.subarray(28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(process.env.TOKEN_ENCRYPTION_KEY, "hex"), iv);
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(body), decipher.final()]).toString("utf8"));
}

let tokenStore = null;
let accessToken = null;
let accessTokenExpiresAt = 0;
let apiDomain = "https://desk.zoho.com";
let orgId = null;

async function tokenRequest(params) {
  const response = await fetch("https://accounts.zoho.com/oauth/v2/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params)
  });
  const data = await response.json();
  if (!response.ok || data.error) throw new Error(data.error || "Zoho token request failed");
  return data;
}
async function getAccessToken() {
  if (accessToken && Date.now() < accessTokenExpiresAt - 60000) return accessToken;
  if (!tokenStore?.refresh_token) throw new Error("Zoho is not connected. Connect from Settings.");
  const data = await tokenRequest({
    refresh_token: tokenStore.refresh_token,
    client_id: process.env.ZOHO_CLIENT_ID,
    client_secret: process.env.ZOHO_CLIENT_SECRET,
    grant_type: "refresh_token"
  });
  accessToken = data.access_token;
  accessTokenExpiresAt = Date.now() + (Number(data.expires_in) || 3600) * 1000;
  if (data.api_domain) apiDomain = data.api_domain;
  return accessToken;
}
async function zohoGet(endpoint, query = {}) {
  const token = await getAccessToken();
  const url = new URL(apiDomain.replace(/\/$/, "") + "/api/v1/" + endpoint.replace(/^\//, ""));
  Object.entries(query).forEach(([k, v]) => url.searchParams.set(k, String(v)));
  const headers = { Authorization: "Zoho-oauthtoken " + token };
  if (orgId) headers.orgId = orgId;
  const response = await fetch(url, { headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const err = new Error(data.message || data.errorCode || "Zoho API request failed");
    err.status = response.status;
    throw err;
  }
  return data;
}

app.get("/auth/zoho", (req, res) => {
  try {
    configCheck();
    const state = crypto.randomBytes(24).toString("hex");
    req.session.zohoState = state;
    const url = new URL("https://accounts.zoho.com/oauth/v2/auth");
    url.search = new URLSearchParams({
      scope: SCOPES,
      client_id: process.env.ZOHO_CLIENT_ID,
      response_type: "code",
      access_type: "offline",
      prompt: "consent",
      redirect_uri: process.env.ZOHO_REDIRECT_URI,
      state
    }).toString();
    res.redirect(url.toString());
  } catch (e) { res.status(500).send(e.message); }
});

app.get("/oauth/callback", async (req, res) => {
  try {
    if (!req.query.code) throw new Error("Zoho did not return an authorization code.");
    if (!req.session.zohoState || req.query.state !== req.session.zohoState) throw new Error("OAuth state mismatch. Please restart the connection.");
    delete req.session.zohoState;
    configCheck();
    const data = await tokenRequest({
      code: req.query.code,
      client_id: process.env.ZOHO_CLIENT_ID,
      client_secret: process.env.ZOHO_CLIENT_SECRET,
      redirect_uri: process.env.ZOHO_REDIRECT_URI,
      grant_type: "authorization_code"
    });
    if (!data.refresh_token) throw new Error("No refresh token returned. Reconnect and approve offline access.");
    tokenStore = { refresh_token: data.refresh_token, created_at: new Date().toISOString() };
    encrypt(tokenStore);
    accessToken = data.access_token;
    accessTokenExpiresAt = Date.now() + (Number(data.expires_in) || 3600) * 1000;
    apiDomain = data.api_domain || apiDomain;

    // Discover the organization associated with this OAuth connection.
    const orgs = await zohoGet("organizations");
    const list = orgs.data || orgs;
    if (Array.isArray(list) && list.length) orgId = String(list.find(x => x.isDefault === true || x.isDefault === "true")?.id || list[0].id);
    res.redirect("/?connected=1");
  } catch (e) { res.status(400).send("Zoho connection failed: " + e.message); }
});

app.get("/api/status", (req, res) => {
  res.json({ connected: !!tokenStore?.refresh_token, apiDomain, orgId: orgId ? "configured" : "pending" });
});

app.get("/api/summary", async (req, res) => {
  try {
    const [tickets, agents, departments] = await Promise.all([
      zohoGet("tickets", { from: 0, limit: 100 }),
      zohoGet("agents", { from: 0, limit: 100 }),
      zohoGet("departments", { from: 0, limit: 100 })
    ]);
    const rows = tickets.data || [];
    const statusCounts = {};
    rows.forEach(t => { const s = t.status || "غير محدد"; statusCounts[s] = (statusCounts[s] || 0) + 1; });
    res.json({
      sampledTickets: rows.length,
      agents: (agents.data || []).length,
      departments: (departments.data || []).length,
      statuses: statusCounts,
      note: "This is a first-page sample, not a full-period KPI. Pagination and historical snapshots are required for accurate reporting."
    });
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.get("/api/agents", async (req, res) => {
  try { res.json(await zohoGet("agents", { from: 0, limit: 100 })); }
  catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});
app.get("/api/departments", async (req, res) => {
  try { res.json(await zohoGet("departments", { from: 0, limit: 100 })); }
  catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});
app.get("/api/tickets", async (req, res) => {
  try {
    const from = Math.max(0, Number(req.query.from || 0));
    res.json(await zohoGet("tickets", { from, limit: 100 }));
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.listen(PORT, () => console.log(`Fathalla Hub running on http://localhost:${PORT}`));
