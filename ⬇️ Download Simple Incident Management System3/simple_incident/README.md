# Simple Incident Management System

FastAPI + HTML/CSS/JavaScript + PostgreSQL. No `.env` or configured session secret.

## Setup (Windows PowerShell)

1. In pgAdmin, create a PostgreSQL database named **incident_management** if it does not exist. Connect to the default `postgres` database before running `CREATE DATABASE incident_management;`.
2. Extract this ZIP, then open the **simple_incident** folder in VS Code.
3. Open the VS Code terminal in this folder and run:

```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn main:app --reload
```

4. Open http://127.0.0.1:8000/login

## Local demo Admin login

- Email: `admin@example.com`
- Password: `Admin@123456`

Engineer accounts can be created at `/register`. Only Engineers can self-register. Passwords are hashed in PostgreSQL.

## Included features

- Admin/Engineer login and protected dashboard
- Engineer registration and Admin-only engineer list API
- Ticket creation, P1/P2/P3, status updates, assignment, pagination
- Incident summary and status/priority graphs
- Application dropdown and real local host CPU/memory graphs (refreshed every 5 seconds)
- FAQ chatbot
- FastAPI endpoints at `/docs` for API inspection

## Notes

- Database connection is hardcoded in `main.py` as `postgres / 12345` for local learning only.
- The Admin is created on first startup **only if no Admin exists**. If you already have an incompatible `users` table from the earlier project, create a fresh database or migrate the schema. Do not delete existing data without backing it up.
- Login tokens are randomly generated and stored in memory. Restarting the server logs everyone out. No manually configured session secret is needed.
- This local learning project is **not production-ready**: hardcoded credentials, default Admin credentials, in-memory sessions, missing CSRF protection and login rate limiting must be addressed before public deployment. Do not expose it to the internet.
- CPU/memory metrics are for the computer running FastAPI, not the selected application. Remote monitoring and response-time probes are not implemented.
