# Vault Notes

Vault Notes is a small, full-stack private-notes app. The `web/` folder is the
Next.js interface; the `api/` folder is a Python FastAPI service that owns
authentication, storage, and encryption. Next.js forwards `/api/*` requests to
FastAPI, so the browser uses one origin and no separate CORS setup is needed.

## How it works

1. Next.js renders the sign-in and notes screens and sends requests to `/api/*`.
2. Its rewrite forwards those requests to FastAPI on port 8000.
3. FastAPI checks the bearer token, validates note ownership, and encrypts note
   titles and bodies with Fernet before storing them in SQLite locally or
   PostgreSQL in a Vercel deployment.
4. On reads and searches, FastAPI decrypts only the signed-in user's notes to
   return results. Passwords are stored as Argon2 hashes, never as plain text.

This is encryption at rest, not end-to-end encryption: the API process and
anyone with the encryption key can decrypt note contents. Search also happens
inside that API process. Keep the key private and backed up.

## Run locally

1. Install the API requirements: `python -m pip install -r api/requirements.txt`.
2. Generate an encryption key and keep it safe. In PowerShell, run:
   `$env:NOTES_ENCRYPTION_KEY = (& python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")`
3. In that same terminal, start the API from the repository root:
   `uvicorn api.main:app --reload --port 8000`
4. In another terminal, install the web dependencies and start Next.js:
   `cd web`, `npm install`, then `npm run dev`.
5. Open `http://localhost:3000`. The API docs are at `/api/docs`.

The same encryption key must be reused after notes have been saved. Losing or
changing it means the API cannot decrypt those notes. Do not commit the key.

## API overview

Protected routes use `Authorization: Bearer <token>`. Registration and login
return a token that expires after 12 hours.

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Check whether the API is responding |
| POST | `/api/auth/register` | Create an account |
| POST | `/api/auth/login` | Sign in |
| POST | `/api/auth/logout` | Revoke the current session |
| GET | `/api/notes` | List the signed-in user's notes |
| POST | `/api/notes` | Create an encrypted note |
| GET | `/api/notes/search?q=...` | Search that user's note titles and content |
| GET | `/api/notes/summary` | Return note count, character count, and latest update |
| GET | `/api/notes/{id}` | Read one owned note |
| PUT | `/api/notes/{id}` | Update one owned note |
| DELETE | `/api/notes/{id}` | Delete one owned note |

Search works over decrypted content in the API process: note titles and bodies
remain encrypted at rest in the database. The summary endpoint likewise only
aggregates the signed-in user's notes.

## Deploy to Vercel with Neon

The frontend and Python API should be deployed as two Vercel projects from the
same Git repository. This keeps the Next.js build and FastAPI runtime separate.
Create a Neon Postgres database first; do not use SQLite for deployed accounts
or notes because Vercel function storage is not persistent.

1. Import the repository in Vercel and create the API project with its Root
   Directory set to `api/`. Add these Production and Preview environment
   variables in Vercel Project Settings:
   - `NOTES_DATABASE_URL`: Neon Postgres connection string (use the pooled
     connection string).
   - `NOTES_ENCRYPTION_KEY`: a newly generated Fernet key. Keep it private and
     backed up; losing or changing it makes saved notes unreadable.
2. Deploy the API project and check its `/api/health` and `/api/docs` routes.
3. Create a second Vercel project from the same repository with Root Directory
   set to `web/`. Set `API_ORIGIN` to the deployed API's origin only, such as
   `https://your-api.vercel.app` (no trailing slash or `/api`).
4. Deploy the web project. Its rewrite proxies `/api/*` to the FastAPI project.

You can deploy from the Vercel dashboard or install and authenticate the
Vercel CLI, then run `vercel --prod` from each project directory. Keep database
URLs and encryption keys in Vercel's encrypted environment-variable settings;
never commit them. No live deployment is configured by this repository until
the Vercel projects and private environment variables are supplied.

## Structure

- `web/app/`: Next.js App Router page, layout, and styling.
- `web/next.config.js`: local API proxy; set `API_ORIGIN` when FastAPI is not
  listening at `http://127.0.0.1:8000`.
- `api/main.py`: FastAPI app, password hashing, bearer sessions, encrypted
  SQLite notes, and REST endpoints.
- `api/tests/test_api.py`: API behavior and per-user isolation tests.

Install the test tools with `python -m pip install -r api/requirements-dev.txt`,
then run API tests from the repository root with `python -m pytest api/tests`.
