# SentinelMail — Product Edition (Student Prototype)

A local, full-stack demonstration of an email-risk investigation workspace.

## What is included
- Responsive multi-section product UI (executive overview, 120-event threat inbox, analyzer, campaign clusters, cases, reports, business value and differentiation).
- FastAPI backend with REST endpoints.
- SQLite database created automatically on first run.
- 120 fictional demonstration email records and three sample investigation cases.
- Explainable rule-based email assessment endpoint.
- CSV export and text incident-report export.

## Run on Windows 10/11
1. Install Python 3.10+ and tick **Add Python to PATH**.
2. Extract this ZIP to a normal folder.
3. Double-click `run_windows.bat`.
4. Wait for installation. When the terminal says the server is running, open `frontend/index.html` in Chrome or Edge.
5. Keep the terminal open while using the app. API documentation: http://127.0.0.1:8000/docs

If Windows blocks the batch file, open Command Prompt in this folder and run:
```bat
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r backend\requirements.txt
py -m uvicorn backend.main:app --reload
```

## API
- `GET /api/health` — health check
- `GET /api/emails` — demo inbox
- `POST /api/analyze` — explainable rule-based email assessment
- `GET /api/cases` — investigation cases
- `POST /api/cases` — create a case

## Important limitations
This is a college prototype, not a production email security product. The records are fictional and seeded for demonstration. The analyzer uses transparent rules, not a trained ML model. It does not connect to real mailboxes, threat feeds, WHOIS, DNS, SPF/DKIM/DMARC verification, or live geolocation. Do not upload confidential or real company emails. A score is a triage aid, not proof of malicious intent. IP geolocation estimates network infrastructure location, not a person's physical location.

## Suggested next development milestones
1. Add secure user login and role-based access.
2. Parse uploaded `.eml` files and preserve originals.
3. Add real SPF/DKIM/DMARC validation and trusted DNS lookups.
4. Train and evaluate an ML classifier on a properly licensed dataset.
5. Add verified threat-intelligence sources and geolocation.
6. Implement immutable audit events, evidence hashing and retention controls.
7. Conduct false-positive testing and usability evaluation.
