# audit/attacks/ - one script per attack

Every script here is one attack, runnable on its own, mapped to the labs in the
course summary (Labs 1-5 and 7-9) plus the findings from the project reports.

Each script attacks the instance you are already running: `http://127.0.0.1:5000`
with its own database `instance/secureshop.db`. Start the project first and leave
it running in its own window:

```bash
python run.py                                     # window one
python audit/attacks/lab1_price_tampering.py      # window two: one attack
python audit/attacks/run_all.py                   # all twenty
```

## It asks what to attack

Before a script runs, it asks you what it should attack: which product and how
many for price tampering, which coupon, which username, which order, which path,
which search term. Every question shows the value the script would use, so
pressing Enter on all of them runs exactly what the report describes:

```
What should this script attack? Press Enter to keep the value in brackets.

  the shop lists its ids at /product/<id>; 5 is the Coffee Makers
  which product id should the attacker add to the cart? [5]:
  the test account starts with $1,000 of credit, so keep the total under that
  how many units? [4]:
```

`run_all.py` asks the same way, once per attack, as it walks through the twenty.
Add `--no-ask` to skip every question and run the whole sweep unattended on the
defaults; a script run with nothing attached to the terminal (a cron job, a
pipe) also takes its defaults instead of waiting.

That is deliberate. The checks read the database to see what an attack actually
changed, and running them against the real database, with real accounts and
orders in it, is the only way to know the defences hold on data that is not
empty. To keep that safe, a run leaves nothing behind: every script registers its
own accounts under names that cannot already exist (`judy_3f9a1c`), and at the end
deletes them with their orders, cart rows and coupon grants, puts the stock and
coupon counters back, and removes anything it created. Run it while you are not
using the shop yourself, so the snapshot it restores is still accurate.

| Flag | What it does |
| --- | --- |
| `--port 5001` | the instance is on another port |
| `--base-url http://host:5000` | a different address |
| `--db-path path/to.db` | a different database |
| `--isolated` | ignore the running instance and start a throwaway copy of the project on a free port with a temporary database |
| `--keep-data` | leave the test accounts the run created |
| `--no-evidence` | do not write the evidence JSON |
| `--yes` | do not ask what to attack; use the defaults in brackets |
| `--no-ask` | (run_all only) pass `--yes` to every script: a full sweep with no questions |

If a script stops with `429`, that is the app's own sign-in limiter and not a
failure: restart the app (`Ctrl-C`, then `python run.py`) because the counters
live in the process, or wait fifteen minutes, then run it again. `run_all.py`
runs the brute-force script last, since that one spends the sign-in budget on
purpose, and lists the scripts the limiter stopped.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `BLOCKED` | the attack was tried and did not work |
| `FINDING` | the attack worked; the row below it says what to fix |
| `INFO` | a neutral fact, for example a header that only applies over HTTPS |

Exit code is 0 when everything is BLOCKED, 1 when there is a FINDING, so
`run_all.py` can sit in a test run.

## The scripts

| Script | Lab | What it tries |
| --- | --- | --- |
| `lab1_price_tampering.py` | 1 | price, total and discount sent from the client; a negative quantity |
| `lab2_coupon_stacking.py` | 2.1 | two coupons on one order, and reusing a coupon after it was spent |
| `lab2_email_truncation.py` | 2.2 | an overlong email and username, and the @dontwannacry.com role trick |
| `lab2_content_discovery.py` | 2.2 | 22 paths: /admin, robots, backups, the database file, .git, /console |
| `lab2_workflow_validation.py` | 2.3 | replaying the place-order request, calling a confirmation step, ordering from an empty cart |
| `lab3_cookie_tampering.py` | 3.1 | changing the session cookie, and adding user_id / is_admin / verify cookies |
| `lab3_brute_force.py` | 3.1 | 12 wrong passwords, and whether any 2FA endpoint exists to walk 0000-9999 |
| `lab5_xss.py` | 5 | reflected XSS in search, stored XSS in a profile name and a product name |
| `lab5_directory_traversal.py` | 5 | eight traversal variants against the static route |
| `lab5_privilege_escalation.py` | 5 / 7 | a normal user on the admin pages and actions, mass assignment, self-demotion |
| `sql_injection.py` | 9 | search, sign-in, coupon, product id, plus a scan for leaked SQL errors |
| `csrf.py` | 5 | a forged profile update from another origin, a state change over GET, SameSite |
| `idor.py` | 5 / 7 | another customer's order and cart row, and walking the order ids |
| `checkout_race.py` | report A1 | six checkout requests at once: orders, credit, stock |
| `account_enumeration.py` | report A4 | does registration say which field collided |
| `weak_passwords.py` | report A8 | four weak passwords and one strong control |
| `security_headers.py` | 9 | the five headers, the Server version, /console and tracebacks |
| `cookie_flags.py` | 9 | HttpOnly, SameSite, Secure, and whether the session survives logout |
| `http_methods.py` | 9 | TRACE, PUT, DELETE, PATCH, OPTIONS |
| `open_redirect.py` | 5 | six next= bypasses and one local control |

`common.py` holds the shared parts: the server launcher, the HTTP client, the
CSRF-token handling and the result table. `run_all.py` runs every script in turn
and prints the ones that came back with a finding.

## What it finds on this project

Every check in every script is BLOCKED, with a handful of INFO rows that record a
neutral fact (`HSTS` only applies over HTTPS, the sign-in throttle answered 429
and so on). Two rows used to be findings and are now closed:

- `cookie_flags.py` -> the session cookie was a signed client-side session, so a
  cookie captured before logout still opened the account. Now every sign-in
  writes a row in `session_tokens`, logout revokes it, and every request checks
  it: the copied cookie answers 302 to the sign-in page.
- `security_headers.py` -> the development server sent
  `Server: Werkzeug/3.0.6 Python/3.10.12`. `server.py` now sends
  `Server: SecureShop`.

The demo administrator (`admin` / `Admin1234`) is a deliberate exception: it is
documented in the README and can be switched off with `SECURESHOP_DEMO_ADMIN=0`.
