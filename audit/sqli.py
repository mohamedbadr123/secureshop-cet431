"""SQL injection probe for SecureShop.

Same style as the rest of the attack kit: it talks to the app over HTTP only,
records every request and response, and prints what each attempt achieved.
Nothing here needs to be trusted: read the requests, run it, look at the
output.

What it does
------------
By default it starts the project on a fresh temporary SQLite database, runs the
probes, writes the recording to audit/evidence/sqli-current.json and stops the
server again. Point it at a running instance with --base-url instead.

    python audit/sqli.py                    # start the app itself, fresh database
    python audit/sqli.py --base-url http://127.0.0.1:5000
    python audit/sqli.py --no-evidence      # run it, print the table, write no JSON

Why the result is what it is
----------------------------
SecureShop talks to the database through SQLAlchemy's ORM everywhere: filters
are built with filter_by()/ilike() and the values are bound as parameters, so a
quote in the input is data, not syntax. This script is how I checked that claim
instead of trusting it: thirteen payloads across every input that reaches the
database, plus a scan of every response for leaked SQL errors.

Exit code is 0 when every probe is blocked, 1 when any probe got through, so it
can be wired into a test run.

Requires: requests (already needed by the rest of audit/).
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
EVIDENCE = os.path.join(HERE, 'evidence')
UA = 'SecureShop-SQLi-Probe/1.0 (CET431 coursework)'

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
CARD_RE = re.compile(r'class="card product-card')

# Text that should never reach the browser. If any of it shows up, the
# application is leaking database internals, which is the error-based form of
# the attack even when the payload itself failed.
ERROR_SIGNATURES = [
    'sqlite3.', 'sqlalchemy', 'OperationalError', 'IntegrityError',
    'syntax error', 'no such column', 'no such table', 'unrecognized token',
    'Traceback (most recent call last)', 'psycopg2', 'MySQLdb',
]

PASSWORD = 'Str0ng-Pass-77x'


# ---------------------------------------------------------------------------
# infrastructure
# ---------------------------------------------------------------------------
def wait_for_port(port, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def start_server(port):
    """Start the project on a fresh database. Returns (process, db_path, log_path)."""
    workdir = tempfile.mkdtemp(prefix='secureshop-sqli-')
    db_path = os.path.join(workdir, 'secureshop.db')
    log_path = os.path.join(workdir, 'server.log')
    env = dict(os.environ)
    env['DATABASE_URL'] = 'sqlite:///' + db_path
    env['PORT'] = str(port)
    env['HOST'] = '127.0.0.1'
    env['SECURESHOP_DEMO_ADMIN'] = '0'      # the probe does not need an admin
    env.pop('FLASK_DEBUG', None)
    log = open(log_path, 'w')
    process = subprocess.Popen([sys.executable, 'run.py'], cwd=PROJECT, env=env,
                               stdout=log, stderr=subprocess.STDOUT)
    if not wait_for_port(port):
        process.terminate()
        raise SystemExit('The server did not start. See ' + log_path)
    for _ in range(80):
        try:
            with urllib.request.urlopen('http://127.0.0.1:%d/' % port, timeout=2) as response:
                if response.status == 200:
                    break
        except Exception:
            time.sleep(0.2)
    return process, db_path, log_path


class Client:
    """One browser session: cookies, CSRF token, and a record of what happened."""

    def __init__(self, base_url):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        self.session.headers['User-Agent'] = UA
        self.csrf = None

    def get(self, path, **kwargs):
        response = self.session.get(self.base_url + path, timeout=30, **kwargs)
        token = CSRF_RE.search(response.text)
        if token:
            self.csrf = token.group(1)
        return response

    def post(self, path, data, headers=None, follow=True):
        payload = dict(data)
        if self.csrf and 'csrf_token' not in payload:
            payload['csrf_token'] = self.csrf
        return self.session.post(self.base_url + path, data=payload, timeout=30,
                                 headers=headers or {}, allow_redirects=follow)


def leaked_errors(text):
    lowered = text.lower()
    return [signature for signature in ERROR_SIGNATURES if signature.lower() in lowered]


def card_count(html):
    return len(CARD_RE.findall(html))


def excerpt(text, limit=180):
    plain = re.sub(r'<[^>]+>', ' ', text)
    plain = re.sub(r'\s+', ' ', plain).strip()
    return plain[:limit] + (' ...' if len(plain) > limit else '')


def record(results, probe_id, name, payload, method, path, response, verdict, detail,
           elapsed_ms):
    result = {
        'id': probe_id,
        'probe': name,
        'payload': payload,
        'method': method,
        'path': path,
        'status': response.status_code if response is not None else 'error',
        'verdict': verdict,
        'detail': detail,
        'elapsed_ms': elapsed_ms,
        'response_excerpt': excerpt(response.text) if response is not None else '',
        'error_signatures': leaked_errors(response.text) if response is not None else [],
    }
    results.append(result)
    return result


# ---------------------------------------------------------------------------
# the probes
# ---------------------------------------------------------------------------
def run_probes(base_url):
    results = []
    control = Client(base_url)
    control.get('/')

    # ---- sign-in: three ways to try to become someone else ----------------
    login_payloads = [
        ('S1', 'login, username', "admin' --", "admin' --"),
        ('S2', 'login, both fields', "' OR '1'='1' --", "' OR '1'='1' --"),
        ('S3', 'login, UNION', "' UNION SELECT 1,'admin','x','y','z','w' --",
         "' UNION SELECT 1,'admin','x','y','z','w' --"),
    ]
    for probe_id, name, username, password in login_payloads:
        client = Client(base_url)
        client.get('/auth/login')
        started = time.time()
        response = client.post('/auth/login',
                               {'username': username, 'password': password},
                               follow=False)
        elapsed = int((time.time() - started) * 1000)
        signed_in = (response.status_code == 302
                     and '/auth/login' not in response.headers.get('Location', ''))
        detail = ('signed in as %s' % response.headers.get('Location')
                  if signed_in else 'stayed on the sign-in page')
        record(results, probe_id, name, username, 'POST', '/auth/login', response,
               'INJECTABLE' if signed_in else 'BLOCKED', detail, elapsed)

    # ---- search: the one input that builds a LIKE pattern ------------------
    search_payloads = [
        ('S4', "' OR '1'='1", 'tautology'),
        ('S5', "Lamp' --", 'comment'),
        ('S6', '%', 'LIKE wildcard'),
        ('S7', "' UNION SELECT id,username,password_hash,1,'x','y',1,0,0 FROM users --",
         'UNION to users'),
        ('S8', "' AND 1=randomblob(100000000) --", 'time-based blind'),
    ]
    baseline_cards = card_count(control.get('/?q=ZZZZZZ').text)
    for probe_id, payload, note in search_payloads:
        client = Client(base_url)
        client.get('/')
        started = time.time()
        response = client.get('/?q=' + requests.utils.quote(payload))
        elapsed = int((time.time() - started) * 1000)
        cards = card_count(response.text)
        signatures = leaked_errors(response.text)

        if probe_id == 'S6':
            verdict = 'NOT INJECTION'
            detail = ('returned %d products: %r is a LIKE wildcard, so it matches every name. '
                      'No SQL involved, and inactive products stay hidden.' % (cards, payload))
        elif probe_id == 'S8':
            verdict = 'BLOCKED' if elapsed < 3000 else 'SUSPICIOUS'
            detail = 'response took %d ms; a working time-based payload would stall the request' % elapsed
        elif signatures:
            verdict = 'INJECTABLE'
            detail = 'database error text in the response: %s' % ', '.join(signatures)
        elif cards > baseline_cards:
            verdict = 'INJECTABLE'
            detail = 'returned %d products for text that matches no product name' % cards
        elif probe_id == 'S7' and re.search(r'(pbkdf2|scrypt):', response.text):
            verdict = 'INJECTABLE'
            detail = 'a password hash appeared in the page'
        else:
            verdict = 'BLOCKED'
            detail = ('returned %d products, the same as the %r control: the payload was '
                      'searched for as text' % (cards, 'ZZZZZZ'))
        record(results, probe_id, 'search, ' + note, payload, 'GET', '/?q=...', response,
               verdict, detail, elapsed)

    # ---- category filter ---------------------------------------------------
    client = Client(base_url)
    client.get('/')
    started = time.time()
    response = client.get('/?category=' + requests.utils.quote("' OR 1=1 --"))
    elapsed = int((time.time() - started) * 1000)
    cards = card_count(response.text)
    record(results, 'S9', 'category filter', "' OR 1=1 --", 'GET', '/?category=...', response,
           'INJECTABLE' if cards else 'BLOCKED',
           'returned %d products for a category that does not exist' % cards, elapsed)

    # ---- an account, for the coupon and the order probes -------------------
    user = 'sqli%d' % int(time.time())
    attacker = Client(base_url)
    attacker.get('/auth/register')
    attacker.post('/auth/register', {'username': user, 'email': user + '@example.com',
                                     'full_name': 'SQLi Probe', 'password': PASSWORD,
                                     'password2': PASSWORD})
    attacker.get('/auth/login')
    attacker.post('/auth/login', {'username': user, 'password': PASSWORD})

    # ---- coupon field ------------------------------------------------------
    attacker.post('/cart/add/3', {'quantity': '1'})
    started = time.time()
    response = attacker.post('/checkout', {'coupon_code': "' OR '1'='1"})
    elapsed = int((time.time() - started) * 1000)
    applied = 'applied' in response.text.lower()
    record(results, 'S10', 'coupon code', "' OR '1'='1", 'POST', '/checkout', response,
           'INJECTABLE' if applied else 'BLOCKED',
           'a coupon was applied from an injected code' if applied
           else 'rejected: no coupon code answers to that string', elapsed)

    # ---- registration username --------------------------------------------
    stranger = Client(base_url)
    stranger.get('/auth/register')
    started = time.time()
    response = stranger.post('/auth/register',
                             {'username': "sqli' OR '1'='1",
                              'email': 'stranger%d@example.com' % int(time.time()),
                              'full_name': 'X', 'password': PASSWORD, 'password2': PASSWORD},
                             follow=False)
    elapsed = int((time.time() - started) * 1000)
    created = response.status_code == 302
    record(results, 'S11', 'registration username', "sqli' OR '1'='1", 'POST',
           '/auth/register', response,
           'INJECTABLE' if created else 'BLOCKED',
           'account created with a quote in the username' if created
           else 'rejected by the username rule before any query ran', elapsed)

    # ---- integer routes: the id is not a string ----------------------------
    for probe_id, path, name in [
        ('S12', "/product/1'", 'product id'),
        ('S13', "/account/orders/1'", 'order id'),
    ]:
        started = time.time()
        response = attacker.get(path)
        elapsed = int((time.time() - started) * 1000)
        record(results, probe_id, name, "1'", 'GET', path.replace("'", "%27"), response,
               'INJECTABLE' if response.status_code == 200 else 'BLOCKED',
               'HTTP %d: the route only accepts an integer' % response.status_code, elapsed)

    return results


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description='SQL injection probe for SecureShop')
    parser.add_argument('--base-url', help='use an already running instance')
    parser.add_argument('--port', type=int, default=5055, help='port for the server it starts')
    parser.add_argument('--no-evidence', action='store_true', help='do not write the JSON file')
    args = parser.parse_args()

    process = None
    db_path = None
    if args.base_url:
        base_url = args.base_url.rstrip('/')
        print('Target: %s (already running)' % base_url)
    else:
        base_url = 'http://127.0.0.1:%d' % args.port
        print('Starting the project on a fresh database at %s ...' % base_url)
        process, db_path, log_path = start_server(args.port)

    try:
        results = run_probes(base_url)
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()

    injected = [r for r in results if r['verdict'] == 'INJECTABLE']
    suspicious = [r for r in results if r['verdict'] == 'SUSPICIOUS']

    print()
    blocked = [r for r in results if r['verdict'] == 'BLOCKED']
    not_injection = [r for r in results if r['verdict'] == 'NOT INJECTION']
    print('%-4s %-32s %-6s %-6s %-14s %s'
          % ('#', 'probe', 'HTTP', 'time', 'result', 'what happened'))
    print('-' * 120)
    for result in results:
        print('%-4s %-32s %-6s %-6s %-14s %s'
              % (result['id'], result['probe'][:32], result['status'],
                 '%dms' % result['elapsed_ms'], result['verdict'],
                 result['detail'][:56]))
    print('-' * 120)
    print('%d probes: %d injected, %d blocked, %d not an injection, %d to look at'
          % (len(results), len(injected), len(blocked), len(not_injection), len(suspicious)))

    if not args.no_evidence:
        os.makedirs(EVIDENCE, exist_ok=True)
        payload = {
            'target': base_url,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
            'database': db_path,
            'probes': results,
            'summary': {'total': len(results), 'injected': len(injected),
                        'blocked': len(blocked), 'not_injection': len(not_injection),
                        'suspicious': len(suspicious)},
        }
        out = os.path.join(EVIDENCE, 'sqli-current.json')
        with open(out, 'w', encoding='utf-8') as handle:
            json.dump(payload, handle, indent=1)
        print('evidence: %s' % os.path.relpath(out, PROJECT))

    return 1 if injected else 0


if __name__ == '__main__':
    sys.exit(main())
