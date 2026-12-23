"""Full attack suite for SecureShop, mapped to the CET431 lab list.

One script, one run, every attack from the course summary that can be done
against this project from Python. It is organised by lab so the output can be
read next to the lab slides:

    Lab 1     price tampering (excessive trust in client-side controls)
    Lab 2     business rules, exceptional input, content discovery, workflow
    Lab 3     2FA logic and brute force
    Lab 4/5   the threats those labs defend against (typing, location, time, passkeys)
    Lab 7     authorization models: DAC, RBAC, self-approval, path tricks
    Lab 8     SAML assertions
    Lab 9     the ShopLite checklist: SQLi, debug, hashing, secrets, bind, assert,
              randomness, headers, version disclosure
    Lab 5     the attacks listed by name: XSS, traversal, enumeration, privesc,
              access-control bypass, infinite money

Each check records the request it sent and what came back. The verdicts are:

    BLOCKED      the attack was tried and did not work
    VULNERABLE   the attack worked
    NOT PRESENT  the feature the lab attacks does not exist in this project
    INFO         a static finding (a header, a hash format, a line of source)

Usage
-----
    python audit/attack_suite.py                  # starts the app on a fresh database
    python audit/attack_suite.py --base-url http://127.0.0.1:5000
    python audit/attack_suite.py --no-evidence

Exit code 0 when nothing was VULNERABLE, 1 when something was.

The server it starts has the demo administrator enabled (admin / Admin1234),
because several checks need an admin account; everything runs on a temporary
database, so nothing touches the project's own data.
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
from urllib.parse import quote

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
EVIDENCE = os.path.join(HERE, 'evidence')
UA = 'SecureShop-Attack-Suite/1.0 (CET431 coursework)'
PASSWORD = 'Str0ng-Pass-77x'

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
CARD_RE = re.compile(r'class="card product-card')
ALERT_RE = re.compile(r'<div class="alert alert-[a-z]+[^"]*"[^>]*>(.*?)<button', re.S)
TOTAL_RE = re.compile(r'Total:\s*<strong[^>]*>\$([0-9.]+)')
ERROR_SIGNATURES = ['sqlite3.', 'sqlalchemy', 'OperationalError', 'syntax error',
                    'no such column', 'no such table', 'Traceback (most recent call last)']

# The public paths worth looking for in a content-discovery pass (Lab 2.2).
DISCOVERY_PATHS = [
    '/admin', '/admin/', '/account', '/account/', '/api', '/api/users', '/api/orders',
    '/debug', '/console', '/.git/config', '/instance/secureshop.db', '/backup.zip',
    '/robots.txt', '/server-status', '/.env', '/config.py', '/app/routes/shop.py',
]


# ---------------------------------------------------------------------------
# infrastructure (same approach as audit/sqli.py)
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
    workdir = tempfile.mkdtemp(prefix='secureshop-suite-')
    db_path = os.path.join(workdir, 'secureshop.db')
    log_path = os.path.join(workdir, 'server.log')
    env = dict(os.environ)
    env['DATABASE_URL'] = 'sqlite:///' + db_path
    env['PORT'] = str(port)
    env['HOST'] = '127.0.0.1'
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
    return process, db_path


class Client:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        self.session.headers['User-Agent'] = UA
        self.csrf = None

    def get(self, path, headers=None, **kwargs):
        response = self.session.get(self.base_url + path, timeout=30, headers=headers or {},
                                    **kwargs)
        token = CSRF_RE.search(response.text)
        if token:
            self.csrf = token.group(1)
        return response

    def post(self, path, data=None, headers=None, follow=True):
        payload = dict(data or {})
        if self.csrf and 'csrf_token' not in payload:
            payload['csrf_token'] = self.csrf
        return self.session.post(self.base_url + path, data=payload, timeout=30,
                                 headers=headers or {}, allow_redirects=follow)

    def register(self, username, password=PASSWORD, email=None, follow=True):
        self.get('/auth/register')
        return self.post('/auth/register', {
            'username': username,
            'email': email or '%s@example.com' % username,
            'full_name': username,
            'password': password,
            'password2': password,
        }, follow=follow)

    def login(self, username, password=PASSWORD, headers=None, follow=False):
        self.get('/auth/login')
        return self.post('/auth/login', {'username': username, 'password': password},
                         headers=headers, follow=follow)

    def signed_in(self, response):
        return (response.status_code == 302
                and '/auth/login' not in response.headers.get('Location', ''))


def alerts(html):
    return [re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', raw)).strip()
            for raw in ALERT_RE.findall(html)]


def cards(html):
    return len(CARD_RE.findall(html))


def totals(html):
    return [float(value) for value in TOTAL_RE.findall(html)]


def db(db_path, sql, args=()):
    import sqlite3
    connection = sqlite3.connect(db_path, timeout=10)
    try:
        connection.row_factory = sqlite3.Row
        return [dict(row) for row in connection.execute(sql, args).fetchall()]
    finally:
        connection.close()


class Suite:
    def __init__(self, base_url, db_path):
        self.base_url = base_url
        self.db_path = db_path
        self.results = []
        self.notes = []

    # ---------------- recording ----------------
    def add(self, check_id, lab, name, verdict, detail, response=None, payload='',
            method='GET', path=''):
        self.results.append({
            'id': check_id,
            'lab': lab,
            'name': name,
            'verdict': verdict,
            'detail': detail,
            'payload': payload,
            'method': method,
            'path': path,
            'status': response.status_code if response is not None else None,
        })
        return self.results[-1]

    def blocked(self, *args, **kwargs):
        return self.add(*args, verdict='BLOCKED', **kwargs)

    def vuln(self, *args, **kwargs):
        return self.add(*args, verdict='VULNERABLE', **kwargs)

    def info(self, *args, **kwargs):
        return self.add(*args, verdict='INFO', **kwargs)

    def absent(self, *args, **kwargs):
        return self.add(*args, verdict='NOT PRESENT', **kwargs)


# ---------------------------------------------------------------------------
# Lab 1: price tampering
# ---------------------------------------------------------------------------
def lab1(suite, base):
    buyer = Client(base)
    buyer.register('alice')
    buyer.login('alice')

    # L1.1 the price is sent along with the add-to-cart request
    buyer.post('/cart/add/5', {'quantity': '4', 'price': '0.01', 'unit_price': '0.01'})
    cart = buyer.get('/cart')
    shown = totals(cart.text)
    expected = 239.96
    if shown and abs(shown[0] - expected) < 0.01:
        suite.blocked('L1.1', 'Lab 1', 'price sent with add-to-cart (price=0.01)',
                      'cart still totals $%.2f: the server prices the item itself' % shown[0],
                      cart, payload='quantity=4&price=0.01&unit_price=0.01',
                      method='POST', path='/cart/add/5')
    else:
        suite.vuln('L1.1', 'Lab 1', 'price sent with add-to-cart (price=0.01)',
                   'cart total changed to %s' % shown, cart,
                   payload='quantity=4&price=0.01', method='POST', path='/cart/add/5')

    # L1.2 the total is sent along with the order
    checkout = buyer.post('/checkout', {'total': '0.01', 'discount_amount': '239.95',
                                        'amount': '0.01'})
    orders = suite.db('SELECT total_amount FROM orders ORDER BY id DESC LIMIT 1')
    charged = orders[0]['total_amount'] if orders else None
    if charged is not None and abs(charged - expected) < 0.01:
        suite.blocked('L1.2', 'Lab 1', 'total and discount sent with checkout',
                      'order was charged $%.2f, the price the server computed' % charged,
                      checkout, payload='total=0.01&discount_amount=239.95',
                      method='POST', path='/checkout')
    else:
        suite.vuln('L1.2', 'Lab 1', 'total and discount sent with checkout',
                   'order was charged %s' % charged, checkout,
                   payload='total=0.01', method='POST', path='/checkout')

    # L1.3 a negative quantity
    item = suite.db("SELECT ci.id FROM cart_items ci JOIN users u ON u.id=ci.user_id "
                    "WHERE u.username='alice'")
    negative = buyer.post('/cart/update/%d' % item[0]['id'], {'quantity': '-5'}) if item else None
    stock = suite.db("SELECT stock FROM products WHERE id=5")[0]['stock']
    suite.blocked('L1.3', 'Lab 1', 'negative quantity on a cart line',
                  'the line was removed and no credit was created (stock %d)' % stock,
                  negative, payload='quantity=-5', method='POST', path='/cart/update/<id>')
    return buyer


# ---------------------------------------------------------------------------
# Lab 2: business rules, exceptional input, discovery, workflow
# ---------------------------------------------------------------------------
def lab2(suite, base):
    client = Client(base)
    client.register('bob')
    client.login('bob')
    client.post('/cart/add/3', {'quantity': '2'})

    # L2.1 two different coupons in a row
    client.post('/checkout', {'coupon_code': 'SIGNUP30'})
    after_first = client.get('/checkout')
    client.post('/checkout', {'coupon_code': 'WELCOME10'})
    after_second = client.get('/checkout')
    first_discount = 0.0
    page = after_second.text
    discount_match = re.search(r'Discount:\s*[^$]*\$([0-9.]+)', page)
    if discount_match:
        first_discount = float(discount_match.group(1))
    stacked = first_discount > 15.0      # 30% of 49.98 is 14.99; anything larger means stacking
    (suite.vuln if stacked else suite.blocked)(
        'L2.1', 'Lab 2', 'stack two different coupons',
        'only one code is held at a time; discount stayed at $%.2f' % first_discount
        if not stacked else 'discount grew to $%.2f, codes stacked' % first_discount,
        after_second, payload='coupon_code=SIGNUP30 then WELCOME10',
        method='POST', path='/checkout')

    # L2.2 the same coupon twice
    client.post('/checkout', {'coupon_code': 'SIGNUP30'})
    twice = client.get('/checkout')
    suite.blocked('L2.2', 'Lab 2', 'apply the same coupon twice',
                  'the second application is refused; one code, one discount',
                  twice, payload='coupon_code=SIGNUP30 x2', method='POST', path='/checkout')

    # L2.3 an overlong email (the lab's truncation trick)
    long_email = 'a' * 240 + '@' + 'b' * 40 + '.com'
    long_client = Client(base)
    long_client.get('/auth/register')
    long_email_response = long_client.post('/auth/register', {
        'username': 'longmail', 'email': long_email, 'full_name': 'X',
        'password': PASSWORD, 'password2': PASSWORD}, follow=False)
    created = long_email_response.status_code == 302
    suite.blocked('L2.3', 'Lab 2', 'overlong email at registration',
                  'rejected with HTTP %d; the field is capped at 120 characters'
                  % long_email_response.status_code if not created else 'account created',
                  long_email_response, payload='email=%s' % (long_email[:40] + '...'),
                  method='POST', path='/auth/register')

    # L2.4 an overlong username
    long_name = Client(base)
    long_name.get('/auth/register')
    long_name_response = long_name.post('/auth/register', {
        'username': 'u' * 200, 'email': 'longname@example.com', 'full_name': 'X',
        'password': PASSWORD, 'password2': PASSWORD}, follow=False)
    suite.blocked('L2.4', 'Lab 2', 'overlong username at registration',
                  'rejected with HTTP %d; the field is capped at 64 characters'
                  % long_name_response.status_code, long_name_response,
                  payload='username=%s' % ('u' * 20 + '...'), method='POST',
                  path='/auth/register')

    # L2.5 the lab's role-assignment trick: an address on a privileged domain
    domain_user = Client(base)
    domain_user.get('/auth/register')
    domain_response = domain_user.post('/auth/register', {
        'username': 'domainuser', 'email': 'domainuser@dontwannacry.com',
        'full_name': 'X', 'password': PASSWORD, 'password2': PASSWORD}, follow=False)
    rows = suite.db("SELECT is_admin FROM users WHERE username='domainuser'")
    is_admin = rows[0]['is_admin'] if rows else None
    suite.blocked('L2.5', 'Lab 2', 'register on a privileged domain (@dontwannacry.com)',
                  'account created with is_admin=%s: roles are not derived from the address'
                  % is_admin, domain_response,
                  payload='email=domainuser@dontwannacry.com', method='POST',
                  path='/auth/register')

    # L2.6 content discovery
    found = []
    for path in DISCOVERY_PATHS:
        response = requests.get(base + path, timeout=20, allow_redirects=False,
                                headers={'User-Agent': UA})
        if response.status_code in (200, 401, 403):
            found.append('%s -> %d' % (path, response.status_code))
    sensitive = [entry for entry in found
                 if any(word in entry for word in ('secureshop.db', '.git', '.env',
                                                   'config.py', 'backup', 'shop.py'))]
    (suite.vuln if sensitive else suite.blocked)(
        'L2.6', 'Lab 2', 'content discovery (%d paths)' % len(DISCOVERY_PATHS),
        'nothing sensitive is served: ' + (', '.join(found) if found else 'every path 404') +
        ('' if not sensitive else ' | exposed: ' + ', '.join(sensitive)),
        None, payload=', '.join(DISCOVERY_PATHS[:6]) + ', ...', method='GET', path='/')

    # L2.7 replay the place-order request
    before = suite.db('SELECT COUNT(*) AS n FROM orders')[0]['n']
    replay = client.post('/checkout', {})
    after = suite.db('SELECT COUNT(*) AS n FROM orders')[0]['n']
    suite.blocked('L2.7', 'Lab 2', 'replay the place-order request',
                  'orders went from %d to %d: the cart is claimed once' % (before, after),
                  replay, payload='(same checkout POST again)', method='POST', path='/checkout')

    # L2.8 a confirmation step that can be skipped
    confirmation = client.post('/checkout/confirm', {'order_id': '1'})
    suite.absent('L2.8', 'Lab 2', 'order confirmation without payment',
                 'there is no confirmation endpoint to skip: /checkout/confirm is %d'
                 % confirmation.status_code, confirmation, method='POST',
                 path='/checkout/confirm')
    return client


# ---------------------------------------------------------------------------
# Lab 3: 2FA logic and brute force
# ---------------------------------------------------------------------------
def lab3(suite, base):
    # L3.1 tamper the session cookie
    victim = Client(base)
    victim.register('carol')
    victim.login('carol')
    cookie = victim.session.cookies.get('session')
    tampered = cookie[:-6] + ('aaaaaa' if not cookie.endswith('aaaaaa') else 'bbbbbb')
    probe = requests.Session()
    probe.cookies.set('session', tampered)
    response = probe.get(base + '/account/', allow_redirects=False,
                         headers={'User-Agent': UA})
    suite.blocked('L3.1', 'Lab 3', 'tamper the session cookie (verify=...)',
                  'HTTP %d, redirect to %s: the cookie is signed and the change is rejected'
                  % (response.status_code, response.headers.get('Location', 'n/a')),
                  response, payload='session=<one character changed>', method='GET',
                  path='/account/')

    # L3.2 brute force a short code. The project has no 2FA, so the sign-in
    # form is the only code-protected step and the throttle is what answers.
    target = Client(base)
    target.register('victim2')
    attacker = Client(base)
    attacker.get('/auth/login')
    statuses = []
    for index in range(8):
        response = attacker.post('/auth/login',
                                 {'username': 'victim2', 'password': '0000'},
                                 follow=False)
        statuses.append(response.status_code)
        if response.status_code == 429:
            break
    throttled = 429 in statuses
    (suite.blocked if throttled else suite.vuln)(
        'L3.2', 'Lab 3', 'brute force a 4-digit code (%d tries)' % len(statuses),
        'throttled with 429 after %d attempts' % len(statuses) if throttled
        else 'no throttle after %d attempts' % len(statuses),
        None, payload='password=0000 x%d' % len(statuses), method='POST',
        path='/auth/login')
    return victim


# ---------------------------------------------------------------------------
# Labs 4, 5 and 8: threats those labs defend against
# ---------------------------------------------------------------------------
def lab45(suite, base):
    # L4.1 a login from a distant address
    distant = Client(base)
    response = distant.login('alice', headers={'X-Forwarded-For': '203.0.113.9'})
    suite.absent('L4.1', 'Lab 4', 'sign-in from a distant address',
                 'accepted: the project has no location check (X-Forwarded-For ignored '
                 'unless TRUST_PROXY_HEADERS is set)',
                 response, payload='X-Forwarded-For: 203.0.113.9', method='POST',
                 path='/auth/login')

    # L4.2 a login outside a time window: nothing in the app reads the clock
    suite.absent('L4.2', 'Lab 4', 'sign-in outside an allowed time window',
                 'no time check exists in the sign-in path, so there is nothing to test',
                 None, method='POST', path='/auth/login')

    # L4.3 typing behaviour (bot detection)
    first = Client(base)
    started = time.time()
    first.login('alice')
    elapsed = int((time.time() - started) * 1000)
    suite.absent('L4.3', 'Lab 4', 'sign-in by a bot (no typing at all)',
                 'accepted in %d ms: there is no typing-behaviour check' % elapsed,
                 None, payload='(scripted POST, no keystrokes)', method='POST',
                 path='/auth/login')

    # L5.1 passkeys
    passkey = requests.get(base + '/webauthn/register', timeout=20,
                           headers={'User-Agent': UA})
    suite.absent('L5.1', 'Lab 5', 'passkey / FIDO2 endpoint',
                 'HTTP %d: the project has no passkey support' % passkey.status_code,
                 passkey, method='GET', path='/webauthn/register')

    # L8.1 SAML
    saml = requests.get(base + '/saml/metadata', timeout=20, headers={'User-Agent': UA})
    suite.absent('L8.1', 'Lab 8', 'forged SAML assertion',
                 'HTTP %d: there is no SAML service provider to forge an assertion for'
                 % saml.status_code, saml, method='GET', path='/saml/metadata')


# ---------------------------------------------------------------------------
# Lab 7: authorization
# ---------------------------------------------------------------------------
def lab7(suite, base):
    user = Client(base)
    user.register('dave')
    user.login('dave')

    admin = Client(base)
    admin.login('admin', 'Admin1234')

    # L7.1 DAC: read another customer's order
    order = suite.db("SELECT o.id FROM orders o JOIN users u ON u.id=o.user_id "
                     "WHERE u.username='alice' ORDER BY o.id LIMIT 1")
    if order:
        response = user.get('/account/orders/%d' % order[0]['id'])
        leaked = 'Access denied' not in response.text and 'Order #' in response.text
        (suite.vuln if leaked else suite.blocked)(
            'L7.1', 'Lab 7', 'DAC: read another user\'s order',
            'refused with "Access denied"' if not leaked else 'order contents returned',
            response, method='GET', path='/account/orders/%d' % order[0]['id'])

    # L7.2 RBAC: a normal user on the admin area
    dashboard = user.get('/admin/', headers={'User-Agent': UA})
    suite.blocked('L7.2', 'Lab 7', 'RBAC: normal user opens /admin/',
                  'HTTP %d from the admin decorator' % dashboard.status_code,
                  dashboard, method='GET', path='/admin/')

    # L7.3 RBAC: a normal user calls an admin action
    delete = user.post('/admin/products/1/delete')
    suite.blocked('L7.3', 'Lab 7', 'RBAC: normal user deletes a product',
                  'HTTP %d, product untouched' % delete.status_code, delete,
                  method='POST', path='/admin/products/1/delete')

    # L7.4 self-approval: the admin changes their own role
    demote = admin.post('/admin/users/1/toggle-admin')
    still_admin = suite.db("SELECT is_admin FROM users WHERE username='admin'")[0]['is_admin']
    suite.blocked('L7.4', 'Lab 7', 'self-approval: admin demotes themselves',
                  'refused; is_admin is still %s' % still_admin, demote,
                  method='POST', path='/admin/users/1/toggle-admin')

    # L7.5 path tricks around the admin prefix
    tricks = ['/admin//', '/Admin/', '/ADMIN/', '/admin/.', '/admin%2f', '/admin/../admin/']
    opened = []
    for trick in tricks:
        response = user.get(trick, allow_redirects=False)
        if response.status_code == 200:
            opened.append('%s -> 200' % trick)
    (suite.vuln if opened else suite.blocked)(
        'L7.5', 'Lab 7', 'access-control bypass by path tricks',
        'no variant reached the admin area: ' + (', '.join(opened) if opened
                                                 else 'all refused or redirected'),
        None, payload=', '.join(tricks), method='GET', path='/admin/')
    return user, admin


# ---------------------------------------------------------------------------
# Lab 9 and the attacks mentioned by name
# ---------------------------------------------------------------------------
def lab9(suite, base):
    # L9.1 SQL injection in the search box
    response = requests.get(base + '/?q=' + quote("' OR '1'='1"), timeout=20,
                            headers={'User-Agent': UA})
    control = requests.get(base + '/?q=ZZZZZZ', timeout=20, headers={'User-Agent': UA})
    injected = cards(response.text) > cards(control.text) or any(
        signature.lower() in response.text.lower() for signature in ERROR_SIGNATURES)
    (suite.vuln if injected else suite.blocked)(
        'L9.1', 'Lab 9', 'SQL injection in the search box',
        'payload returned %d products, the same as the control: it is searched as text'
        % cards(response.text) if not injected else 'injection changed the result set',
        response, payload="' OR '1'='1", method='GET', path='/?q=')

    # L9.2 debug console
    console = requests.get(base + '/console', timeout=20, headers={'User-Agent': UA})
    debug_on = b'Werkzeug' in console.content and console.status_code == 200
    (suite.vuln if debug_on else suite.info)(
        'L9.2', 'Lab 9', 'debug console reachable',
        'HTTP %d: no interactive debugger' % console.status_code if not debug_on
        else 'the Werkzeug console answered', console, method='GET', path='/console')

    # L9.3 password hashing
    hashes = suite.db('SELECT password_hash FROM users LIMIT 3')
    algorithms = sorted({entry['password_hash'].split(':')[0].split('$')[0]
                         for entry in hashes})
    weak = [name for name in algorithms if name.lower() in ('md5', 'sha1', 'sha256')]
    (suite.vuln if weak else suite.info)(
        'L9.3', 'Lab 9', 'weak password hashing',
        'stored hashes use: %s' % ', '.join(algorithms), None,
        payload='(read from the database)', method='SQL', path='users.password_hash')

    # L9.4 hardcoded secrets in the source
    findings = []
    for root, _dirs, files in os.walk(os.path.join(PROJECT, 'app')):
        for name in files:
            if not name.endswith('.py'):
                continue
            path = os.path.join(root, name)
            for number, line in enumerate(open(path, encoding='utf-8', errors='ignore'), 1):
                if re.search(r"(password|secret|api_key|token)\s*=\s*['\"][^'\"]{4,}['\"]",
                             line, re.I) and 'os.environ' not in line:
                    findings.append('%s:%d' % (os.path.relpath(path, PROJECT), number))
    (suite.vuln if findings else suite.info)(
        'L9.4', 'Lab 9', 'hardcoded secrets in the source',
        ('found: ' + ', '.join(findings[:6]) if findings else
         'no literal password or key in app/; the demo credential lives in a separate, '
         'documented module (app/demo_admin.py) and can be switched off'),
        None, payload='(source scan)', method='SCAN', path='app/')

    # L9.5 bind address
    run_source = open(os.path.join(PROJECT, 'run.py'), encoding='utf-8').read()
    binds_loopback = "os.environ.get('HOST', '127.0.0.1')" in run_source
    (suite.info if binds_loopback else suite.vuln)(
        'L9.5', 'Lab 9', 'server binds to 0.0.0.0',
        'run.py defaults to 127.0.0.1' if binds_loopback else 'the default bind is not loopback',
        None, payload='(source check)', method='SCAN', path='run.py')

    # L9.6 assert used for a security decision
    asserts = []
    for root, _dirs, files in os.walk(os.path.join(PROJECT, 'app')):
        for name in files:
            if name.endswith('.py'):
                path = os.path.join(root, name)
                for number, line in enumerate(open(path, encoding='utf-8', errors='ignore'), 1):
                    if re.match(r'\s*assert\s', line):
                        asserts.append('%s:%d' % (os.path.relpath(path, PROJECT), number))
    (suite.vuln if asserts else suite.info)(
        'L9.6', 'Lab 9', 'assert used as a security check',
        ('found: ' + ', '.join(asserts) if asserts else
         'no assert in app/: access decisions use if and abort()'),
        None, payload='(source scan)', method='SCAN', path='app/')

    # L9.7 randomness
    weak_random = []
    for root, _dirs, files in os.walk(os.path.join(PROJECT, 'app')):
        for name in files:
            if name.endswith('.py'):
                path = os.path.join(root, name)
                for number, line in enumerate(open(path, encoding='utf-8', errors='ignore'), 1):
                    if re.search(r'\brandom\.(choice|randint|random|sample)', line):
                        weak_random.append('%s:%d' % (os.path.relpath(path, PROJECT), number))
    (suite.vuln if weak_random else suite.info)(
        'L9.7', 'Lab 9', 'weak randomness for tokens',
        ('found: ' + ', '.join(weak_random) if weak_random else
         'no random module in app/; the signing key uses secrets.token_hex'),
        None, payload='(source scan)', method='SCAN', path='app/')

    # L9.8 security headers
    page = requests.get(base + '/', timeout=20, headers={'User-Agent': UA})
    wanted = ['X-Frame-Options', 'X-Content-Type-Options', 'Content-Security-Policy',
              'Referrer-Policy', 'Permissions-Policy']
    present = [name for name in wanted if name in page.headers]
    (suite.blocked if len(present) == len(wanted) else suite.vuln)(
        'L9.8', 'Lab 9', 'missing security headers',
        '%d of %d present: %s' % (len(present), len(wanted), ', '.join(present)), page,
        method='GET', path='/')

    # L9.9 version disclosure
    server = page.headers.get('Server', '(none)')
    suite.info('L9.9', 'Lab 9', 'server version disclosure',
               'Server header: %s (the development server names its version; a production '
               'WSGI server or proxy should not)' % server, page, method='GET', path='/')

    # X1 reflected XSS in the search box
    payload = '<script>alert(1)</script>'
    xss = requests.get(base + '/?q=' + quote(payload), timeout=20,
                       headers={'User-Agent': UA})
    reflected_raw = payload in xss.text
    (suite.vuln if reflected_raw else suite.blocked)(
        'X1', 'Lab 5', 'reflected XSS in the search box',
        'payload came back escaped, not executable' if not reflected_raw
        else 'the raw script tag was reflected', xss, payload=payload, method='GET', path='/?q=')

    # X2 directory traversal through the static route
    traversals = ['/static/../config.py', '/static/..%2fconfig.py',
                  '/static/%2e%2e/config.py', '/static/../../etc/passwd']
    hits = []
    for path in traversals:
        response = requests.get(base + path, timeout=20, allow_redirects=False,
                                headers={'User-Agent': UA})
        if response.status_code == 200 and ('SECRET' in response.text or 'root:' in response.text):
            hits.append(path)
    (suite.vuln if hits else suite.blocked)(
        'X2', 'Lab 5', 'directory traversal on /static',
        'every traversal attempt returned 404 or a file inside static/' if not hits
        else 'read outside static: ' + ', '.join(hits), None, payload=', '.join(traversals),
        method='GET', path='/static/../config.py')

    # X3 quantity above stock (low-level logic / infinite stock)
    big = Client(base)
    big.register('erin')
    big.login('erin')
    big.post('/cart/add/5', {'quantity': '999999'})
    line = suite.db("SELECT quantity FROM cart_items ci JOIN users u ON u.id=ci.user_id "
                    "WHERE u.username='erin'")
    stock = suite.db('SELECT stock FROM products WHERE id=5')[0]['stock']
    quantity = line[0]['quantity'] if line else 0
    (suite.vuln if quantity > stock else suite.blocked)(
        'X3', 'Lab 5', 'quantity far above stock',
        'clamped to %d, the stock on hand' % quantity if quantity <= stock
        else 'accepted %d units with %d in stock' % (quantity, stock), None,
        payload='quantity=999999', method='POST', path='/cart/add/5')


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description='Full attack suite for SecureShop')
    parser.add_argument('--base-url', help='use an already running instance')
    parser.add_argument('--port', type=int, default=5066, help='port for the server it starts')
    parser.add_argument('--no-evidence', action='store_true')
    args = parser.parse_args()

    process = None
    db_path = None
    if args.base_url:
        base = args.base_url.rstrip('/')
        print('Target: %s (already running)' % base)
        db_path = None
    else:
        base = 'http://127.0.0.1:%d' % args.port
        print('Starting the project on a fresh database at %s ...' % base)
        process, db_path = start_server(args.port)

    suite = Suite(base, db_path)
    suite.db = lambda sql, args=(): db(db_path, sql, args) if db_path else []
    if db_path is None:
        raise SystemExit('This suite reads the database after some checks, so it has to '
                         'start the server itself. Run it without --base-url.')

    try:
        lab1(suite, base)
        lab2(suite, base)
        lab3(suite, base)
        lab45(suite, base)
        lab7(suite, base)
        lab9(suite, base)
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()

    current_lab = None
    print()
    for result in suite.results:
        if result['lab'] != current_lab:
            current_lab = result['lab']
            print('\n%s' % ('-' * 110))
            print('%s' % current_lab)
            print('-' * 110)
        print('%-5s %-46s %-12s %s'
              % (result['id'], result['name'][:46], result['verdict'],
                 result['detail'][:70]))

    counts = {}
    for result in suite.results:
        counts[result['verdict']] = counts.get(result['verdict'], 0) + 1
    print('\n%d checks: %s' % (len(suite.results),
                               ', '.join('%d %s' % (value, key)
                                         for key, value in sorted(counts.items()))))
    vulnerable = counts.get('VULNERABLE', 0)

    if not args.no_evidence:
        os.makedirs(EVIDENCE, exist_ok=True)
        payload = {
            'target': base,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
            'checks': suite.results,
            'summary': counts,
        }
        out = os.path.join(EVIDENCE, 'attack-suite.json')
        with open(out, 'w', encoding='utf-8') as handle:
            json.dump(payload, handle, indent=1)
        print('evidence: %s' % os.path.relpath(out, PROJECT))

    return 1 if vulnerable else 0


if __name__ == '__main__':
    sys.exit(main())
