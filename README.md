# SecureShop

SecureShop is a Flask and SQLite e-commerce demonstration for the CET431 Software Security project (Phase 1 build, hardened in Phase 2).

## Features

- Account registration, login, logout, profile management and password change
- Product search, category filtering, and pagination
- Per-user carts, inventory checks, checkout, store credit, and coupons
- Coupons issued to an account: `SIGNUP30` at registration, `WELCOME10` at first sign-in
- User order history, a coupon wallet, and an admin dashboard
- CSRF protection on state-changing forms, server-side validation, password hashing, ownership checks, and security response headers

## Local setup

Requires Python 3.10 or newer.

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

Open http://127.0.0.1:5000. On first run, the app creates the SQLite database and sample catalog. It does not create accounts with published passwords. Register a regular account in the UI. To bootstrap an administrator on a trusted first run, set these environment variables before starting the app:

```powershell
$env:BOOTSTRAP_ADMIN_USERNAME = 'shopadmin'
$env:BOOTSTRAP_ADMIN_EMAIL = 'admin@example.test'
$env:BOOTSTRAP_ADMIN_PASSWORD = '<your own long random password>'
python run.py
```

Replace the password placeholder with your own value; do not paste it literally. Bootstrap creates an administrator only when no admin exists. Clear the bootstrap variables after the first launch.

### Demo administrator (course submission)

For the CET431 demonstration the project also ships a fixed administrator login:

| Username | Password |
| --- | --- |
| `admin` | `Admin1234` |

The account is created automatically at startup, whichever way the application is started:

```powershell
python run.py        # or: flask run   (both call create_app)
```

How it is wired: `app/demo_admin.py` holds the three constants and the function that creates or resets the account, writing the hash through the normal `User.set_password()` path (Werkzeug scrypt). `create_app()` calls it at the end of startup (`app/__init__.py`), after the tables and the sample catalogue, so `python run.py`, `flask run` and a WSGI server all produce the same working account. It creates the account if it is missing, promotes it and resets its password to `Admin1234` if it exists, prints the credentials once in the console, and clears the in-process rate limiter so a previous run's failed attempts cannot lock it out.

The account also starts with $1,000 of store credit and a grant for every coupon in the catalogue, so My Coupons and the checkout page show all of them and each one can be applied without waiting for a registration or a first sign-in. `app/demo_admin.py` issues those grants through the same `UserCoupon` rows a customer gets, and only for coupons that are active at the moment the app starts; a coupon created later in `/admin` is granted on the next start. It is a one-line change if the marked build should start with a different balance: `DEMO_ADMIN_CREDIT` in `app/demo_admin.py`.

To turn it off completely, start with `SECURESHOP_DEMO_ADMIN=0` (PowerShell: `$env:SECURESHOP_DEMO_ADMIN = '0'`). To reset the account on its own without starting the server, run `python seed_admin.py`.

This is a demo credential and nothing else. It bypasses the 12-character composition policy in `app/security.py` on purpose (that policy still applies to every password a user chooses), it is a known password, and it is the first thing an assessor will flag. Delete `app/demo_admin.py`, the `_seed_demo_admin` call in `app/__init__.py` and the `admin` row before using this application for anything real, or simply start it with `SECURESHOP_DEMO_ADMIN=0`. For deployment, set a long random `SECRET_KEY`, configure `DATABASE_URL`, serve through a production WSGI server and HTTPS reverse proxy, and set `SESSION_COOKIE_SECURE=true` and `TRUST_PROXY_HEADERS=true`. The development server is bound to `127.0.0.1` and must not be exposed publicly.

## Documentation in this submission

| Path | What it is |
| --- | --- |
| `docs/Report1_Attack_Report.pdf` | Attack report: eight attacks measured against two builds, then all twenty scripts, one per attack, with the requests, the commands and the results |
| `docs/Report2_Defence_Report.pdf` | Defence report: what I changed for each attack, the file and function that holds it, and the line the script printed afterwards |
| `docs/Guide_20_Attacks_AR.pdf` | Arabic guide to the same twenty attacks, for the discussion rather than the submission |
| `audit/attacks/` | The twenty attack scripts, one per attack (`audit/attacks/README.md` explains how to run them) |
| `audit/evidence/` | What each run recorded, one JSON file per script |

## Running the attack scripts

Every script in `audit/attacks/` attacks the instance that is already running:

```bash
python run.py                                     # in one window, leave it running
python audit/attacks/lab1_price_tampering.py      # in another
python audit/attacks/run_all.py                   # all twenty
```

The default target is `http://127.0.0.1:5000` with `instance/secureshop.db`, so the run happens
against the real application with the real data in it, which is the point: a check that only passes
on an empty database has not been shown to survive contact with real rows. Each script registers its
own short-lived accounts, reads the database to see what the attack actually changed, and at the end
deletes those accounts together with their orders, cart rows and coupon grants, and puts the stock
counts and coupon counters it moved back where they were. `--keep-data` skips that cleanup if you
want to look at the wreckage.

| Flag | What it does |
| --- | --- |
| `--port 5001` | the instance is on another port |
| `--base-url http://host:5000` | a different address |
| `--db-path path/to.db` | a different database |
| `--isolated` | ignore the running instance and give the script a throwaway copy of the project on a free port with a temporary database |
| `--keep-data` | leave the test accounts the run created |
| `--no-evidence` | do not write `audit/evidence/<script>.json` |

A full run costs about thirty registrations and forty sign-ins from one address, which is what the
per-address throttling in `app/routes/auth.py` is sized for. If a script stops with
`429`, that is the sign-in limiter doing its job: restart the app (the counters live in the process)
or wait fifteen minutes, then run that script again. `run_all.py` runs the brute-force script last
for the same reason and lists the scripts the limiter stopped.

## Sessions and the Server header

Two things were still open in the last build and are closed in this one.

* **A session cookie now dies at logout.** Flask keeps the session in a signed cookie, so the server
  has no record of it and a copy taken before logout used to stay valid until it expired. Every
  sign-in now also writes a row in `session_tokens` (`app/models.py:SessionToken`), logout marks it
  revoked (`app/security.py:revoke_session_token`), and every request checks that the row is still
  live (`app/__init__.py:reject_revoked_sessions`). "Remember me" is gone for the same reason: a
  remember cookie is a second credential that outlives the session and logout cannot revoke a copy
  of it.
* **The server no longer announces its version.** Werkzeug answered every request with
  `Server: Werkzeug/<version> Python/<version>`. `server.py:SecureShopRequestHandler` replaces that
  with `Server: SecureShop`, and `run.py` uses it. It covers `python run.py`; behind a production
  WSGI server or reverse proxy, that server sends its own banner and has to be configured the same
  way.

## Coupons (Phase 2)

Coupons are either **issued** to an account or **public**.

| Code | Discount | How it is obtained | Who can use it |
| --- | --- | --- | --- |
| `SIGNUP30` | 30% (max $100) | Issued once at registration | Only the account it was issued to |
| `WELCOME10` | 10% (max $100) | Issued once at first successful sign-in | Only the account it was issued to |
| `NEWSLETTER15` | 15% (max $50) | Public newsletter code | Any signed-in customer |

- Issuance is recorded in `user_coupons`, with a unique constraint on `(user_id, coupon_id, reason)`. Signing in again, or signing out and back in, cannot mint a second coupon.
- A private code typed by an account that does not hold it is rejected, so codes cannot be shared between accounts.
- Each coupon is still single-use per account (`coupon_redemptions`), and the redemption is recorded in the same transaction as the order.
- `NEWCUST5` was removed in Phase 2. If an older database still contains it, startup deletes it (or deactivates it when redemptions reference it).
- Customers see what they hold on **My Coupons**, and the checkout page lists the coupons that are still available.

## Security notes

- Passwords are stored with Werkzeug's password hashing. New passwords need 12-128 characters, at least three character types, no common words or number sequences, and must not contain the username or email name.
- Flask-WTF validates CSRF tokens on POST requests.
- SQLAlchemy ORM queries are used; user-controlled values are not interpolated into SQL.
- Jinja autoescaping remains enabled and no template marks data as safe.
- Login redirects are restricted to the current host.
- Product image URLs accept HTTP or HTTPS only, and product images are loaded with `referrerpolicy="no-referrer"`.
- Admin deletion actions deactivate products and coupons so order and redemption history remains intact.
- Security headers include a restrictive Content Security Policy (no inline scripts; the confirm dialogs use `static/js/app.js`), clickjacking protection, MIME sniffing protection, and a referrer policy. Authenticated pages are sent with `Cache-Control: no-store`.
- Sign-in, registration, newsletter signup, coupon entry and checkout are rate limited per address and per account. The limiter is in-process, so a multi-worker deployment needs a shared store (Redis) or edge rate limiting.
- Checkout runs in one transaction with conditional `UPDATE` statements: the cart is claimed, the credit is debited and the stock is decremented only when the database still agrees, so parallel submits cannot double-spend credit or oversell stock.
- Changing the email address on an account requires the current password.
- The sample store-credit workflow is for demonstration. It is not a payment processor; production commerce needs transactional payment integration, email verification, stronger concurrency controls, migrations, monitoring, and operational rate limiting.

Flask's session cookie is signed, not encrypted. Treat it as a bearer credential. The local signing key is generated into `instance/.secret_key` (mode 0600), which is excluded from version control. Never publish the key, database, or session cookie.

## Known limitations

- Money is stored as SQLite `FLOAT`. Totals are rounded to two decimals at every boundary, but production code should use integer cents or `NUMERIC`.
- Every new account starts with $1000 of demo store credit. Registration is rate limited, but a demo store has no email verification, so it is not a real anti-abuse control.
- The rate limiter keeps counters in process memory; restarting the app clears them.
- `db.create_all()` is used instead of migrations. One small startup step adds the `coupons.is_public` column to an older database; anything larger needs Alembic.

## Project structure

```text
app/
  routes/       Flask blueprints
  templates/    Server-rendered pages
  static/js/    Small script for confirm dialogs (CSP has no inline scripts)
  forms.py      WTForms validation and CSRF-aware forms
  models.py     SQLAlchemy models
  security.py   Rate limiter, password policy, coupon issuance
config.py       Application and cookie configuration
run.py          Local development entry point
tests/          Regression tests (Phase 1 + Phase 2)
```

Run the included regression suite with:

```powershell
python -m unittest discover -s tests -v
```
