# GuardUG on Vercel

Website and email security check-ups for small organisations. Enter a domain, get a risk rating,
plain-English explanations, fix steps, and a PDF report. Runs on **Vercel** (dashboard + Python API + daily cron)
with **Supabase** for login and storage.

```
Browser (public/)  --token-->  Flask app (app.py, one Vercel function)  --service key-->  Supabase (Postgres)
                                  |-- guard/ scanner (7 checks, runs in parallel, 100s deadline)
                                  |-- PDF report generated in memory
Vercel Cron (daily)  ->  /api/cron  ->  re-scans domains whose last scan is ~28+ days old (max 2 per run)
```

## Deploy in 10 steps

**A. Supabase (database + login)**
1. Create a project at supabase.com. Pick the region closest to you (South Africa / Cape Town if offered).
2. SQL Editor -> New query -> paste `supabase/schema.sql` -> Run.
3. Authentication -> Providers -> Email: **turn OFF "Allow new users to sign up"** (this is your private tool).
4. Authentication -> Users -> **Add user** -> your email and a strong password.
5. Project Settings -> API: copy the **URL**, the **anon public** key, and the **service_role** key.
   The service_role key is a master key: it goes ONLY into Vercel environment variables, never into any file in this repo.

**B. Put your two public values in `public/config.js`**
```js
window.GUARDUG = { SUPABASE_URL: "https://xxxx.supabase.co", SUPABASE_ANON_KEY: "eyJ...(anon key)" };
```

**C. Vercel**
6. Push this folder to a GitHub repo (private), then vercel.com -> Add New Project -> import it.
   Vercel detects Flask from `requirements.txt` and `app.py` automatically. Leave the preset on the auto-detected
   **Flask** and leave build/output settings empty.
   (Or with the CLI: `npm i -g vercel` then `vercel` in this folder.)
7. Settings -> Environment Variables (Production):

| Name | Value |
|---|---|
| `SUPABASE_URL` | your project URL |
| `SUPABASE_ANON_KEY` | anon public key |
| `SUPABASE_SERVICE_KEY` | service_role key |
| `ADMIN_EMAILS` | your login email (comma-separate to allow more). Empty = nobody allowed |
| `CRON_SECRET` | a long random string, letters and numbers only |
| `GUARDUG_COMPANY` | your business name (printed on PDFs) |
| `GUARDUG_CONTACT` | email / phone printed on PDFs |
| `NVD_API_KEY` | optional, free from nvd.nist.gov, makes CVE lookups faster |

8. Deploy (or Redeploy after adding variables; env vars only apply to new deployments).
9. Open `https://YOUR-APP.vercel.app/api/health`: all five values should say `true`.
10. Open the site, sign in, record a client authorization under **Clients**, then run a scan.

## Limits and settings you should know
- Vercel Hobby functions can run up to 300 s and cron once per day (checked in Vercel's docs on 8 Dec 2026). `vercel.json` gives `app.py` 300 s (the Hobby maximum); the scanner stops each scan at 100 s and reports unfinished checks as "Timed out".
- Cron runs at a random minute within the hour set in `vercel.json` (Hobby). It scans at most `CRON_MAX_SCANS` (default 2) domains per day, only those with a valid (under 12 months old) authorization, so ~50+ clients per month.
- Optional: set the function region near you (Project Settings -> Functions -> region, e.g. Cape Town `cpt1`), and keep Supabase in the same region for speed.
- Monthly emails are not built yet: results are stored; open History and download the PDF. (Next step: send via Resend/Brevo from `api/cron.py`.)
- **Check Vercel's acceptable-use terms for port probing before you rely on the port check from Vercel.** It only runs for domains with a signed authorization, but I have not verified how Vercel treats it. If it is blocked or flagged, move `ports_check` to a small VPS and keep the rest on Vercel.
- Never put `SUPABASE_SERVICE_KEY` in `config.js`, the repo, or the browser.

## Security design
- Every API call re-verifies the Supabase login token and checks the email is in `ADMIN_EMAILS` (fail closed).
- Tables use Row Level Security with no policies: the browser's anon key can read nothing; only the server can.
- Web scans can never target private/internal addresses or custom ports; "lab mode" exists only in the CLI.
- Active checks (ports, exposed files, old TLS) only run when a valid signed authorization covers the domain.
- The dashboard builds pages with text nodes only (no innerHTML), because scan data comes from other people's servers.
- The site ships strict security headers and a CSP in `vercel.json` (your own tool should score well on itself).

## Run locally without Vercel
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python cli.py demo                                      # sample PDF in reports/
python -m unittest discover -s tests                    # offline tests
python cli.py scan example.co.ug --client "Example School" --pdf reports/example.pdf
```
With no `SUPABASE_*` variables the CLI stores history in a local SQLite file (`data/`). With them set, the CLI uses Supabase too.
`python cli.py scan 127.0.0.1:8000 --lab --offline` scans your own lab machine.

## Folder map
```
app.py                 Flask entrypoint: /api/scan, /api/scans, /api/report, /api/authorizations, /api/cron, /api/health
vercel.json            function limit, daily cron, security headers
public/                index.html, app.js, style.css, config.js  (dashboard)
supabase/schema.sql    tables + row-level security
guard/                 scanner, 7 checks, plain-English knowledge base (kb.py), scoring, PDF report, storage
tests/                 offline tests (local vulnerable servers, fake DB, real handler classes)
docs/AUTHORIZATION_TEMPLATE.md
```

## Troubleshooting
- `PYTHON_ENTRYPOINT_NOT_FOUND` at build: you are deploying an old version that used separate `api/*.py` files. This version uses a single `app.py` (Flask), which is what Vercel's current Python runtime expects. Make sure `app.py` and `requirements.txt` (with `flask`) are at the repository root, not inside a sub-folder.
- Site opens but API calls fail: open `/api/health` and `Deployment -> Functions -> Logs` in Vercel.
- Login works but every call says "not allowed": your email is missing from `ADMIN_EMAILS` (redeploy after editing).
- Run the same app locally: `pip install -r requirements.txt` then `python app.py` and open http://localhost:3000 (set the same environment variables first).

## Rules that don't change
No exploitation, no password guessing, no data download. Written permission before any active scan.
A finding needs proof; version-based CVE findings stay "Needs manual check". Keep improving `guard/kb.py` after every client.
