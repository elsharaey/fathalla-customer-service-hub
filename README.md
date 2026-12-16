# Fathalla Customer Service Hub — Zoho Desk starter

A read-only starter integration for a single Zoho Desk organization.

## What is included
- OAuth 2.0 authorization-code flow with offline refresh token.
- Encrypted-at-rest refresh token file (`tokens.enc`) using AES-256-GCM.
- Server-side API proxy (credentials and tokens are not exposed to the browser).
- Initial read-only dashboard for sampled tickets, agents, departments, and ticket status counts.
- API routes: `/api/status`, `/api/summary`, `/api/agents`, `/api/departments`, `/api/tickets`.

## Requirements
- Node.js 18+ (uses built-in `fetch`).
- A Zoho API Console Server-based Application.
- HTTPS and persistent storage for any hosted deployment.

## Local setup
1. Extract the ZIP and open this folder in a terminal.
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Generate secrets:
   - `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"` for `TOKEN_ENCRYPTION_KEY`.
   - `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"` for `SESSION_SECRET`.
5. In Zoho API Console create a **Server-based Application**.
6. Set the authorized redirect URI exactly to `http://localhost:3000/oauth/callback` for local testing.
7. Fill `ZOHO_CLIENT_ID`, `ZOHO_CLIENT_SECRET`, `ZOHO_REDIRECT_URI`, `TOKEN_ENCRYPTION_KEY`, and `SESSION_SECRET` in `.env`.
8. Run `npm start`, open `http://localhost:3000`, then click **ربط Zoho Desk** and approve the requested read-only scopes.

## OAuth scopes
- `Desk.tickets.READ`
- `Desk.basic.READ`
- `Desk.organization.READ`
- `Desk.search.READ`

The OAuth endpoint in this starter is `accounts.zoho.com`. The API host is taken from `api_domain` returned by Zoho after token exchange, rather than permanently assuming a data center.

## Important implementation notes
- This is an integration starter, not a production-ready multi-user application.
- The current session store is Express MemoryStore and is suitable only for local testing. Replace it with a persistent, secure session store before deployment.
- The encrypted refresh token file is suitable only for a single-instance pilot. For production, use a managed secrets vault or encrypted database with backups and access controls.
- Add authentication and role-based authorization for managers and supervisors before exposing employee-level data.
- The summary endpoint samples only the first 100 tickets. Implement pagination, incremental sync, historical snapshots, timezone rules, and SLA/business-hours logic before using the figures for performance decisions.
- Verify the exact ticket/agent/department fields and pagination behavior against the company's Zoho Desk edition and custom fields.
- Never commit `.env` or `tokens.enc`. Do not send Client Secret, access tokens, refresh tokens, or customer data in chat.
- Deploy behind HTTPS. Configure the production `BASE_URL` and matching Zoho redirect URI before connecting the production portal.
