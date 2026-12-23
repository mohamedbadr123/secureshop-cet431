# Changelog

## Course submission: a check against the running project, and the race it found

- **The check ran against the running project, and it is recorded.** One `python run.py` process, started from the project folder, served all 350 requests the twenty scripts sent (33 registrations, 33 sign-ins, 20 checkouts, 14 `/admin/` requests, 5 searches). The database held 1 user and 0 orders before the run and the same after it. Nothing else was listening when the run ended.
- **Found while probing: a lost registration race answered HTTP 500.** Four simultaneous registrations of one username gave one account and three 500s, because the form's "is this name taken" check is not atomic and the unique constraint's exception was not caught. Fixed in `app/routes/auth.py:register()` and, for the same race on the email address, in `app/routes/account.py:profile()`: the commit is wrapped, the session is rolled back and the page answers with the same sentence the form gives. Six simultaneous registrations now answer 200 six times, one row is created, and the log has no 500 in it.
- **New test** in `tests/test_session_security.py` that makes the commit raise the constraint violation and checks the page says "already registered" instead of the error page. The suite is 22 tests.
- **Both reports restructured the way the project needs them read.** `Report1_Attack_Report.pdf` now gives, for every attack, the script file, what happened and whether it was blocked, plus a section on how the run is proved to have hit the real project. `Report2_Defence_Report.pdf` gives, for every attack, why it was blocked, what the change was (file and function) and the line the script printed. 25 and 29 pages.

## Course submission: the scripts run against the running instance, and the last two findings closed

- **The attack scripts now attack the instance you are running.** Default target `http://127.0.0.1:5000` with `instance/secureshop.db`, instead of starting a throwaway copy on a free port. `--isolated` brings the old behaviour back; `--port`, `--base-url` and `--db-path` point elsewhere.
- **A run leaves the database as it found it.** Each script registers its own accounts with unique names (`judy_3f9a1c`, never a fixed `judy` that might already exist), tracks them, and deletes them at the end with their orders, order items, cart rows, coupon grants, redemptions and session rows. It snapshots products and coupons first and puts stock, prices, `is_active` and `used_count` back, and deletes products or coupons the run created. `--keep-data` skips the cleanup. Verified on a database holding one customer and one order: identical before and after.
- **Three scripts were reading the wrong rows on a non-empty database** and reported a finding that was their own bug: `lab1_price_tampering`, `lab2_coupon_stacking` and `checkout_race` took the newest order or a global count instead of their own account's. All three are now scoped to the account the run created.
- **A stopped script says why.** A `429` from the app's limiter raises `Throttled`, prints what happened and how to clear it (restart the app; the counters are in the process), writes an INFO row in the evidence and exits 2, which `run_all.py` reports separately from a finding. `run_all.py` also runs `lab3_brute_force.py` last, because that script spends the sign-in budget on purpose.
- **The per-address limits are sized for a demonstration run** (`app/routes/auth.py`): 60 sign-in attempts per address per 15 minutes and 40 registrations per hour. The control that stops a password guesser is unchanged and is the per-account bucket: five attempts per account, including the right password while the block lasts. The comment in the file says which bucket does which job.
- **A session cookie now dies at logout.** New `SessionToken` model (`app/models.py`), `start_session_token()` / `revoke_session_token()` / `session_is_live()` in `app/security.py`, `reject_revoked_sessions()` in `app/__init__.py`, and `logout()` revokes before it clears. A cookie copied before logout answers 302 to the sign-in page instead of opening the account.
- **"Remember me" removed** (`app/forms.py`, `app/templates/auth/login.html`): a remember cookie is a second credential that outlives the session, and logout cannot revoke a copy of it.
- **The Server header no longer names the framework version.** New `server.py:SecureShopRequestHandler` (used by `run.py`) sends `Server: SecureShop` instead of `Werkzeug/3.0.6 Python/3.10.12`.
- **Seven new tests** (`tests/test_session_security.py`): a copied cookie after logout, a cookie whose row is gone, an old cookie after a new sign-in, one live row per session, the Server banner, and the removed remember-me field.
- **The reports were rebuilt from the new evidence.** `Report1_Attack_Report.pdf` now covers all twenty scripts (25 pages), `Report2_Defence_Report.pdf` has a section per attack with the file, the function and the line the script printed (27 pages), and `docs/Guide_20_Attacks_AR.pdf` is an Arabic guide to the same twenty for the discussion.

## Course submission: the demo administrator holds every coupon

- **`app/demo_admin.py` grants the administrator every active coupon.** New `grant_all_coupons()`, called from `seed_demo_admin()` after the account is committed, inserts a `UserCoupon` for each coupon in the catalogue with reason `demo_admin`, so `/account/coupons` and the coupon list at checkout show them all and each code can be applied. It skips a coupon the account already holds, so a restart adds nothing; coupons an administrator creates later are granted on the next start.
- **The account starts with $1,000 of store credit** (`DEMO_ADMIN_CREDIT`) instead of $0, so the coupons can be tried at checkout in a build that ships no orders. Change the constant to change the balance.
- **`issue_coupon()` now treats a coupon as already held whatever the reason.** The old check included `reason` in the lookup, so a coupon the account held from one path could be granted again by another and appear twice on My Coupons (seen with `WELCOME10`, held both from first sign-in and from the demo grant). The lookup is now on `(user_id, coupon_id)`; the unique constraint on `(user_id, coupon_id, reason)` stays as the protection against two concurrent issuers. `grant_all_coupons()` uses the same pair for its existence check.

## Course submission: fixed demonstration administrator

- **Added `app/demo_admin.py`.** Creates the account `admin` (email `admin@secureshop.local`) with the password `Admin1234`, or resets it if it already exists: `is_admin`, `is_confirmed`, and the password are set on every start. The hash is written with the normal `User.set_password()` path (Werkzeug scrypt); only the 12-character composition policy is skipped, because a fixed demo credential cannot satisfy a policy that rejects dictionary words and the account name.
- **`create_app()` calls it at the end of startup** (`app/__init__.py`), after `db.create_all()` and the sample data, when `SECURESHOP_DEMO_ADMIN` is not set to 0. Every way of starting the application therefore produces the same working account: `python run.py`, `flask run`, or a WSGI server importing the factory. The credentials are printed once in the console, and the in-process rate limiter is cleared so an earlier run's failed attempts cannot lock the account out.
- **`seed_admin.py`** is now a thin command-line wrapper around the same function, for resetting the account without starting the server.
- **`SECURESHOP_DEMO_ADMIN=0`** disables the whole mechanism and leaves the application with no administrator, which is the state a real deployment should start in.
- **`README.md`** documents the credentials, the wiring and the removal steps. This is a deliberate demo-only exception to "no published passwords"; it must be removed before any real deployment.

## Phase 2 (hardening + account coupons)

### Blocking bug fixed first

- **`app/forms.py:58` stopped the app from importing.** `URL(require_tld=True, schemes={'http', 'https'})` passes a `schemes` argument that WTForms 3.1.2 does not have, so `python run.py` died with `TypeError: URL.__init__() got an unexpected keyword argument 'schemes'`. Replaced with a small `HttpUrl` validator (`app/forms.py`) that rejects anything that is not a full `http://` or `https://` URL with a host, and still rejects embedded credentials.

### New: coupons issued to an account

- **`SIGNUP30` (30%) is issued at registration.** `app/routes/auth.py` calls `issue_signup_coupon()` right after the account is committed; the customer sees it in the confirmation flash and on **My Coupons**.
- **`WELCOME10` (10%) is issued on the first successful sign-in.** `issue_first_login_coupon()` runs after `login_user()`. Issuance is idempotent, so signing out and back in does not mint another coupon.
- **New model `UserCoupon`** (`app/models.py`): one row per `(user_id, coupon_id, reason)` with a unique constraint. That constraint, not an `if` statement, is what makes issuance once-per-account even under concurrent logins.
- **Private vs public codes.** `Coupon.is_public` is new. `WELCOME10` and `SIGNUP30` are private: they only work for an account that holds a grant, so the code cannot be shared with friends. `NEWSLETTER15` stays public because the newsletter form is open to visitors. Admin-created coupons default to public, with a checkbox for each.
- **`NEWCUST5` removed** from the seed data and from every reference. Startup also deletes it from an existing database (or deactivates it if redemptions point at it).
- **New pages:** My Coupons (`/account/coupons`) lists issued coupons with an Available/Used badge; the checkout page lists the coupons the customer can still use.

### Security fixes

| # | Finding | Fix |
| --- | --- | --- |
| 1 | Checkout was read-then-write, so parallel submits could place several orders against one balance and one stock count (confirmed: 6 parallel POSTs made 3 orders, 2 orders for one $59.99 charge, 40 units sold from 22). | `_place_order()` now claims the cart with a `DELETE ... WHERE user_id = :id` and checks the affected row count, debits credit with `UPDATE users SET store_credit = store_credit - :total WHERE id = :id AND store_credit >= :total`, and decrements stock with `UPDATE products SET stock = stock - :q WHERE id = :pid AND stock >= :q`, rolling back when a row count is not 1. |
| 2 | One-time coupons could be redeemed twice under concurrency. | The redemption insert relies on the existing unique `(user_id, coupon_id)` constraint; an `IntegrityError` rolls the whole order back with a friendly message. `used_count` is incremented with an atomic `UPDATE`. |
| 3 | Duplicate cart rows for the same product were possible under concurrency. | Unique constraint `uq_cart_user_product` on `cart_items`, with `IntegrityError` handling in `add_to_cart`. |
| 4 | No rate limiting anywhere: password guessing, account farming, coupon guessing. | In-process limiter (`app/security.py`) applied to login (10/15 min per address, 5/15 min per account+address), registration (10/h per address), newsletter (5/h), coupon entry (10/min per account) and checkout (30/min per account). Exceeding a limit returns a 429 page. |
| 5 | Weak passwords: only a length check, so `aaaaaaaaaaaa` and `123456789012` were accepted. | `password_problems()`: 12-128 characters, at least three character classes, at least six distinct characters, no common password or dictionary/number-sequence fragment, and it must not contain the username or the email name. |
| 6 | Registration told an attacker whether a username or an email existed. | One shared message for both cases. |
| 7 | The coupon form was an oracle: "invalid", "already used" and "limit reached" were different messages. | Unknown, un-issued, exhausted and misconfigured codes all return the same message; "already used" is only shown to the account that used it. |
| 8 | HSTS never reached the browser behind a TLS proxy (`request.is_secure` stayed false). | `ProxyFix` is applied when `TRUST_PROXY_HEADERS=true`, so `request.is_secure` and generated URLs reflect the real scheme. |
| 9 | Authenticated pages (orders, coupons, cart) were cacheable. | `Cache-Control: no-store, private` on authenticated responses. |
| 10 | CSP forbade inline scripts, but the admin delete buttons used `onsubmit="return confirm(...)"`, so the confirmations silently did nothing. | `data-confirm` attributes plus `static/js/app.js`. Also removed `data:` from `img-src` and added `referrerpolicy="no-referrer"` to product images so third-party image hosts do not learn the page URL. |
| 11 | The email address on an account could be changed with only a session cookie (it is the address password resets would use). | Changing the email requires the current password. |
| 12 | No way to change a password at all. | `/account/password`, rate limited, requires the current password, and rejects reusing it. |
| 13 | The last administrator could be demoted, locking everyone out of the admin area. | `toggle_admin` refuses to demote the only remaining admin. |
| 14 | Successful login redirected to `''`, sending an empty `Location` header, so the browser bounced back to the login page. | Default the target to the store front before the host check. |
| 15 | No request size cap: a huge form body was parsed into memory. | `MAX_CONTENT_LENGTH = 1 MB`, with a 413 page. |
| 16 | The Werkzeug debugger could be turned on while bound to a public interface. | `run.py` refuses to start with `FLASK_DEBUG` on unless the bind address is loopback. |
| 17 | Unhandled errors rendered the framework's default page. | Plain 400/403/404/413/429/500 pages with no internals. |
| 18 | A product with no description crashed the store front (`description[:60]` on `None`). | Template guards the value. |
| 19 | An admin could configure a 90% coupon that the checkout silently capped at 50%. | The admin form is limited to the 50% ceiling the checkout enforces. |
| 20 | `Werkzeug==3.0.3` is affected by GHSA-q34m-jh98-gwm2 (form-data resource exhaustion). | Pinned `Werkzeug==3.0.6`. |
| 21 | Logout left the rest of the session (for example a coupon code) behind for the next person on the browser. | `session.clear()` on logout. |

### Verified, not changed (already correct)

Password hashing (scrypt), CSRF on every POST, ownership checks on cart items and orders, `HttpOnly`/`SameSite=Lax` session cookie, `session_protection='strong'`, safe `?next=` handling, POST-only logout, ORM-only queries, autoescaping with no `|safe`, admin decorator on every admin route, secret key generated to `instance/.secret_key` at mode 0600 and git-ignored, no secrets in the repository.

### Tests

- `tests/test_csrf_product.py` still passes unchanged.
- `tests/test_phase2_coupons.py` added: seeded coupons, `SIGNUP30` once at registration, `WELCOME10` once at first login (and not again after repeated logins), per-account grants, private code rejected for an account that does not hold it, public code accepted, discount math and redemption recorded, overspend refused, password policy.

### Files touched

`config.py`, `run.py`, `requirements.txt`, `README.md`, `app/__init__.py`, `app/models.py`, `app/forms.py`, `app/security.py` (new), `app/routes/auth.py`, `app/routes/shop.py`, `app/routes/account.py`, `app/routes/admin.py`, `app/templates/base.html`, `app/templates/account/{index,profile,coupons,password}.html`, `app/templates/shop/{index,product_detail,cart,checkout}.html`, `app/templates/admin/{products,coupons,coupon_form}.html`, `app/templates/errors/error.html` (new), `app/static/js/app.js` (new), `tests/test_phase2_coupons.py` (new).
