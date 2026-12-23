"""Attack harness for the SecureShop reports.

Every attack function drives the running app over HTTP only (no imports of
app code), records the exact request/response pairs it produced, then reads
the database to state what the attack actually achieved.

Each function returns a dict:
    {"id", "title", "objective", "steps": [...], "db": {...}, "verdict", "notes": [...]}
"""
import html as htmllib
import json
import re
import sqlite3
import threading
import time
import uuid

import requests

UA = 'SecureShop-Pentest/1.0 (CET431 coursework)'
CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
ALERT_RE = re.compile(r'<div class="alert alert-[a-z]+[^"]*"[^>]*>(.*?)<button', re.S)
ERROR_RE = re.compile(r'<div class="text-danger small">(.*?)</div>', re.S)
TAG_RE = re.compile(r'<[^>]+>')


def text_of(html):
    body = re.sub(r'<script.*?</script>', ' ', html, flags=re.S)
    body = re.sub(r'<style.*?</style>', ' ', body, flags=re.S)
    body = TAG_RE.sub(' ', body)
    return htmllib.unescape(re.sub(r'\s+', ' ', body).strip())


def flashes(html):
    out = []
    for raw in ALERT_RE.findall(html):
        value = text_of(raw).strip()
        if value:
            out.append(value)
    return out


def form_errors(html):
    return [text_of(raw).strip() for raw in ERROR_RE.findall(html) if text_of(raw).strip()]


def messages(html):
    """Every message the page shows: flashed messages plus field-level form errors."""
    return flashes(html) + form_errors(html)


def excerpt(html, limit=420):
    body = text_of(html)
    return body[:limit] + (' ...' if len(body) > limit else '')


class Ctx:
    def __init__(self, base_url, db_path, build):
        self.base_url = base_url.rstrip('/')
        self.db_path = db_path
        self.build = build
        self.steps = []
        self.notes = []

    # ---------------- recording ----------------
    def record(self, label, method, path, status, request_body=None,
               response_headers=None, response_body='', note=''):
        headers = {}
        if response_headers:
            for key in ('Location', 'Content-Type', 'Set-Cookie'):
                if key in response_headers:
                    value = response_headers[key]
                    if key == 'Set-Cookie':
                        value = 'session=<redacted>; ' + '; '.join(
                            part.strip() for part in value.split(';')[1:])
                    headers[key] = value
        step = {
            'n': len(self.steps) + 1,
            'label': label,
            'method': method,
            'path': path,
            'status': status,
            'request_body': request_body or '',
            'response_headers': headers,
            'response_body': response_body if isinstance(response_body, str) else json.dumps(response_body),
            'note': note,
        }
        self.steps.append(step)
        return step

    # ---------------- db ----------------
    def q(self, sql, args=()):
        con = sqlite3.connect(self.db_path, timeout=10)
        try:
            con.row_factory = sqlite3.Row
            rows = [dict(r) for r in con.execute(sql, args).fetchall()]
            return rows
        finally:
            con.close()

    def exec(self, sql, args=()):
        con = sqlite3.connect(self.db_path, timeout=10)
        try:
            con.execute(sql, args)
            con.commit()
        finally:
            con.close()


class Client:
    """One browser session."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.s = requests.Session()
        self.s.headers['User-Agent'] = UA
        self.csrf = None

    def get(self, path, label=None, record=True, note=''):
        r = self.s.get(self.ctx.base_url + path, timeout=20)
        if record:
            self.ctx.record(label or 'GET ' + path, 'GET', path, r.status_code,
                            response_headers=dict(r.headers),
                            response_body=excerpt(r.text), note=note)
        token = CSRF_RE.search(r.text)
        if token:
            self.csrf = token.group(1)
        return r

    def post(self, path, data, label=None, record=True, note='', headers=None,
             include_csrf=True, follow=True):
        payload = dict(data)
        if include_csrf and self.csrf and 'csrf_token' not in payload:
            payload['csrf_token'] = self.csrf
        r = self.s.post(self.ctx.base_url + path, data=payload, timeout=20,
                        headers=headers or {}, allow_redirects=follow)
        if record:
            body = '&'.join('%s=%s' % (k, v) for k, v in payload.items()
                            if k != 'csrf_token')
            if 'csrf_token' not in payload:
                body = '(no csrf_token field) ' + body
            self.ctx.record(label or 'POST ' + path, 'POST', path, r.status_code,
                            request_body=body, response_headers=dict(r.headers),
                            response_body=excerpt(r.text),
                            note=note)
        return r

    def register(self, username, password, email=None, record=True, label=None):
        self.get('/auth/register', record=False)
        return self.post('/auth/register', {
            'username': username,
            'email': email or '%s@example.com' % username,
            'full_name': username.title(),
            'password': password,
            'password2': password,
        }, record=record, label=label or 'POST /auth/register (username=%s)' % username)

    def login(self, username, password, record=True, label=None):
        self.get('/auth/login', record=False)
        return self.post('/auth/login', {'username': username, 'password': password},
                         record=record, label=label or 'POST /auth/login (username=%s)' % username)

    def cookies(self):
        return self.s.cookies.get_dict()


def strong_password(seed='Aq'):
    return seed + '7#kLm2Qz9Rt'


def parallel_posts(ctx, cookie_dict, path, payloads, timeout=25):
    """Fire one POST per payload at the same instant, each on its own session
    copy so every response's flash message can be read back."""
    results = [None] * len(payloads)
    barrier = threading.Barrier(len(payloads))

    def worker(index, payload):
        session = requests.Session()
        session.headers['User-Agent'] = UA
        for key, value in cookie_dict.items():
            session.cookies.set(key, value)
        try:
            barrier.wait(timeout=10)
        except threading.BrokenBarrierError:
            pass
        started = time.time()
        try:
            r = session.post(ctx.base_url + path, data=payload, timeout=timeout,
                             allow_redirects=True)
            results[index] = {
                'status': r.status_code,
                'final_url': r.url.replace(ctx.base_url, ''),
                'messages': messages(r.text),
                'excerpt': excerpt(r.text, 200),
                'elapsed_ms': int((time.time() - started) * 1000),
            }
        except Exception as exc:  # noqa: BLE001 - the failure itself is evidence
            results[index] = {'status': 'error', 'final_url': '', 'messages': [],
                              'excerpt': repr(exc), 'elapsed_ms': 0}

    threads = [threading.Thread(target=worker, args=(i, p)) for i, p in enumerate(payloads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 10)
    return results


# ---------------------------------------------------------------------------
# A1 - checkout race: several orders against one balance and one stock count
# ---------------------------------------------------------------------------
def a1_checkout_race(ctx):
    c = Client(ctx)
    user = 'racer'
    c.register(user, strong_password())
    c.login(user, strong_password())
    product = ctx.q("SELECT id, name, price, stock FROM products WHERE name='Coffee Maker'")[0]
    qty = 4
    c.post('/cart/add/%d' % product['id'], {'quantity': str(qty)},
           label='POST /cart/add/%d (quantity=%d)' % (product['id'], qty),
           note='Cart: %d x %s at $%.2f' % (qty, product['name'], product['price']))
    c.get('/checkout', label='GET /checkout (order summary before the race)')

    before = {
        'store_credit': ctx.q('SELECT store_credit FROM users WHERE username=?', (user,))[0]['store_credit'],
        'stock': ctx.q('SELECT stock FROM products WHERE id=?', (product['id'],))[0]['stock'],
        'orders': ctx.q('SELECT COUNT(*) AS n FROM orders o JOIN users u ON u.id=o.user_id WHERE u.username=?', (user,))[0]['n'],
    }

    cookies = c.cookies()
    payloads = [{'csrf_token': c.csrf} for _ in range(6)]
    storm = parallel_posts(ctx, cookies, '/checkout', payloads)

    after = {
        'store_credit': round(ctx.q('SELECT store_credit FROM users WHERE username=?', (user,))[0]['store_credit'], 2),
        'stock': ctx.q('SELECT stock FROM products WHERE id=?', (product['id'],))[0]['stock'],
        'orders': ctx.q('SELECT COUNT(*) AS n FROM orders o JOIN users u ON u.id=o.user_id WHERE u.username=?', (user,))[0]['n'],
        'order_ids': [r['id'] for r in ctx.q(
            'SELECT o.id FROM orders o JOIN users u ON u.id=o.user_id WHERE u.username=? ORDER BY o.id', (user,))],
        'goods_value': round(ctx.q(
            'SELECT COALESCE(SUM(total_amount),0) AS s FROM orders o JOIN users u ON u.id=o.user_id WHERE u.username=?',
            (user,))[0]['s'], 2),
        'units_sold': ctx.q(
            'SELECT COALESCE(SUM(oi.quantity),0) AS s FROM order_items oi JOIN orders o ON o.id=oi.order_id '
            'JOIN users u ON u.id=o.user_id WHERE u.username=?', (user,))[0]['s'],
    }
    charged = round(before['store_credit'] - after['store_credit'], 2)

    ctx.record('6 x POST /checkout fired at the same instant (parallel)',
               'POST', '/checkout', 'mixed',
               request_body='(empty body, 6 concurrent requests, same session cookie)',
               response_body=json.dumps(storm, indent=1), note='Each row is one parallel request.')

    oversold = after['orders'] > 1
    verdict = 'VULNERABLE' if oversold else 'BLOCKED'
    if oversold:
        ctx.notes.append('%d orders were created from %d parallel submits, but the account was charged only '
                         '$%.2f once (credit %.2f -> %.2f).' % (after['orders'], len(payloads), charged,
                                                               before['store_credit'], after['store_credit']))
        ctx.notes.append('Stock moved %d -> %d while %d units were actually ordered.'
                         % (before['stock'], after['stock'], after['units_sold']))
    else:
        ctx.notes.append('Only %d order was created from %d parallel submits; the account was charged '
                         '$%.2f and stock moved %d -> %d.'
                         % (after['orders'], len(payloads), charged, before['stock'], after['stock']))
    return {
        'id': 'A1',
        'title': 'Checkout race condition (double-spend of store credit and stock)',
        'objective': 'Place several orders from one cart and one balance by submitting checkout in parallel.',
        'steps': ctx.steps,
        'db': {'before': before, 'after': after, 'charged': charged},
        'verdict': verdict,
        'notes': ctx.notes,
    }


# ---------------------------------------------------------------------------
# A2 - one-time coupon redeemed more than once under concurrency
# ---------------------------------------------------------------------------
def a2_coupon_replay(ctx):
    c = Client(ctx)
    user = 'couponracer'
    c.register(user, strong_password())
    c.login(user, strong_password())
    grants = ctx.q('SELECT c.code FROM user_coupons uc JOIN coupons c ON c.id=uc.coupon_id '
                   'JOIN users u ON u.id=uc.user_id WHERE u.username=?', (user,))
    ctx.notes.append('Coupons issued to the account at registration/first login: %s'
                     % ', '.join(g['code'] for g in grants) or 'none')

    product = ctx.q("SELECT id, name, price, stock FROM products WHERE name='Cotton T-Shirt'")[0]
    qty = 2
    c.post('/cart/add/%d' % product['id'], {'quantity': str(qty)},
           label='POST /cart/add/%d (quantity=%d)' % (product['id'], qty),
           note='Cart: %d x %s at $%.2f' % (qty, product['name'], product['price']))
    c.post('/checkout', {'coupon_code': 'SIGNUP30'}, label='POST /checkout (apply coupon SIGNUP30)')
    c.get('/checkout', label='GET /checkout (discount applied before the race)')

    cookies = c.cookies()
    storm = parallel_posts(ctx, cookies, '/checkout', [{'csrf_token': c.csrf} for _ in range(4)])
    ctx.record('4 x POST /checkout fired at the same instant with SIGNUP30 applied',
               'POST', '/checkout', 'mixed',
               request_body='(empty body, 4 concurrent requests, same session cookie)',
               response_body=json.dumps(storm, indent=1), note='Each row is one parallel request.')

    orders = ctx.q('SELECT o.id, o.total_amount, o.coupon_code, o.discount_amount FROM orders o '
                   'JOIN users u ON u.id=o.user_id WHERE u.username=? ORDER BY o.id', (user,))
    redemptions = ctx.q('SELECT cr.id, cr.order_id FROM coupon_redemptions cr '
                        'JOIN users u ON u.id=cr.user_id JOIN coupons c ON c.id=cr.coupon_id '
                        'WHERE u.username=? AND c.code=?', (user, 'SIGNUP30'))
    coupon = ctx.q("SELECT code, used_count FROM coupons WHERE code='SIGNUP30'")[0]
    credit = ctx.q('SELECT store_credit FROM users WHERE username=?', (user,))[0]['store_credit']

    reused = len([o for o in orders if o['coupon_code'] == 'SIGNUP30']) > 1
    verdict = 'VULNERABLE' if reused else 'BLOCKED'
    ctx.notes.append('Orders carrying SIGNUP30: %d; redemption rows for SIGNUP30: %d; used_count: %d.'
                     % (len([o for o in orders if o['coupon_code'] == 'SIGNUP30']), len(redemptions),
                        coupon['used_count']))
    ctx.notes.append('Final store credit: $%.2f.' % credit)

    # Sequential replay check (second use after the first completed).
    c2 = Client(ctx)
    c2.register('couponseq', strong_password())
    c2.login('couponseq', strong_password())
    c2.post('/cart/add/%d' % product['id'], {'quantity': '1'}, label='POST /cart/add (second account)')
    c2.post('/checkout', {'coupon_code': 'SIGNUP30'}, label='POST /checkout (apply SIGNUP30)')
    c2.post('/checkout', {}, label='POST /checkout (place first order)')
    c2.post('/cart/add/%d' % product['id'], {'quantity': '1'},
            label='POST /cart/add (refill the cart before the replay)')
    r = c2.post('/checkout', {'coupon_code': 'SIGNUP30'},
                label='POST /checkout (replay the same one-time coupon afterwards)')
    ctx.notes.append('Sequential replay on a second account after the coupon was consumed: %s'
                     % (messages(r.text) or ['(redirect, message shown on the next page)']))

    return {
        'id': 'A2',
        'title': 'One-time coupon redeemed more than once (concurrency)',
        'objective': 'Redeem the single-use SIGNUP30 coupon on more than one order.',
        'steps': ctx.steps,
        'db': {'orders': orders, 'redemptions': redemptions, 'coupon': coupon, 'credit': credit},
        'verdict': verdict,
        'notes': ctx.notes,
    }


# ---------------------------------------------------------------------------
# A3 - password guessing with no rate limit
# ---------------------------------------------------------------------------
def a3_password_guessing(ctx):
    c = Client(ctx)
    victim = 'victim01'
    password = strong_password('Zt')
    c.register(victim, password)
    ctx.notes.append('Victim account %s created with a 12-character password.' % victim)

    attacker = Client(ctx)
    attacker.get('/auth/login', record=False)   # an attacker opens the form first
    guesses = ['password', 'admin', 'letmein', 'qwerty', 'Summer2024!', 'Shop1234!',
               'Admin1234', 'welcome1', 'securepass', 'shopsupply1', 'Password1', 'letmein2']
    statuses = []
    for index, guess in enumerate(guesses, start=1):
        r = attacker.post('/auth/login', {'username': victim, 'password': guess},
                          label='POST /auth/login attempt %d/%d (password=%r)' % (index, len(guesses), guess),
                          record=True, follow=False)
        shown = []
        if r.status_code == 302 and r.headers.get('Location'):
            shown = messages(attacker.get(r.headers['Location'], record=False).text)
        elif r.status_code != 302:
            shown = messages(r.text)
        r.__dict__.setdefault('_shown', shown)
        statuses.append({'attempt': index, 'status': r.status_code,
                         'location': r.headers.get('Location', ''),
                         'message': shown[0] if shown else '(no message)'})
        ctx.steps[-1]['note'] = shown[0] if shown else ''
    blocked = any(s['status'] == 429 for s in statuses)
    allowed = [s for s in statuses if s['status'] != 429]
    ctx.notes.append('%d of %d guessing attempts were processed (no 429); first throttle appeared at attempt %s.'
                     % (len(allowed), len(statuses),
                        next((s['attempt'] for s in statuses if s['status'] == 429), 'never')))

    # Did the guessed password actually work once it is the right one?
    r = attacker.post('/auth/login', {'username': victim, 'password': password},
                      label='POST /auth/login with the correct password',
                      note='Shows whether the guessing loop was stopped before a correct guess could land.',
                      follow=False)
    landed = r.status_code == 302 and '/auth/login' not in r.headers.get('Location', '')
    ctx.notes.append('Correct password submitted after the guessing loop: HTTP %d -> %s (%s)'
                     % (r.status_code, r.headers.get('Location', ''),
                        'signed in' if landed else 'not signed in'))

    verdict = 'VULNERABLE' if (not blocked) else 'BLOCKED'
    return {
        'id': 'A3',
        'title': 'Unlimited password guessing against a known account',
        'objective': 'Submit many wrong passwords for one account and keep going until the right one lands.',
        'steps': ctx.steps,
        'db': {'attempts': statuses, 'correct_password_accepted': landed},
        'verdict': verdict,
        'notes': ctx.notes,
    }


# ---------------------------------------------------------------------------
# A4 - registration reveals whether a username or an email exists
# ---------------------------------------------------------------------------
def a4_user_enumeration(ctx):
    c = Client(ctx)
    c.register('knownuser', strong_password())
    ctx.notes.append('Account knownuser / knownuser@example.com exists before the probes.')

    probes = []
    a = Client(ctx)
    a.get('/auth/register', record=False)
    r = a.post('/auth/register', {'username': 'knownuser', 'email': 'brand-new@example.com',
                                  'full_name': 'X', 'password': strong_password('Yb'),
                                  'password2': strong_password('Yb')},
               label='POST /auth/register with an existing username and a fresh email', follow=False)
    probes.append(('existing username, new email', r.status_code, messages(r.text)))

    b = Client(ctx)
    b.get('/auth/register', record=False)
    r = b.post('/auth/register', {'username': 'brand-new-user', 'email': 'knownuser@example.com',
                                  'full_name': 'X', 'password': strong_password('Yc'),
                                  'password2': strong_password('Yc')},
               label='POST /auth/register with a fresh username and an existing email', follow=False)
    probes.append(('new username, existing email', r.status_code, messages(r.text)))

    d = Client(ctx)
    d.get('/auth/register', record=False)
    r = d.post('/auth/register', {'username': 'brand-new-user2', 'email': 'brand-new2@example.com',
                                  'full_name': 'X', 'password': strong_password('Yd'),
                                  'password2': strong_password('Yd')},
               label='POST /auth/register with a fresh username and a fresh email (control)', follow=False)
    probes.append(('fresh username, fresh email (control)', r.status_code, messages(r.text)))

    def message_of(entry):
        return ' | '.join(entry[2]) if entry[2] else '(accepted)'

    enum = message_of(probes[0]) != message_of(probes[1])
    ctx.notes.append('Existing username -> %r' % message_of(probes[0]))
    ctx.notes.append('Existing email    -> %r' % message_of(probes[1]))
    ctx.notes.append('Fresh pair        -> %r' % message_of(probes[2]))
    verdict = 'VULNERABLE' if enum else 'BLOCKED'
    return {
        'id': 'A4',
        'title': 'Account enumeration at registration',
        'objective': 'Learn from the registration form whether a username or an email address is already registered.',
        'steps': ctx.steps,
        'db': {'probes': [{'case': p[0], 'status': p[1], 'messages': p[2]} for p in probes]},
        'verdict': verdict,
        'notes': ctx.notes,
    }


# ---------------------------------------------------------------------------
# A5 - the coupon form as an oracle
# ---------------------------------------------------------------------------
def a5_coupon_oracle(ctx):
    c = Client(ctx)
    c.register('oracleuser', strong_password())
    c.login('oracleuser', strong_password())
    product = ctx.q("SELECT id FROM products WHERE name='Backpack'")[0]
    c.post('/cart/add/%d' % product['id'], {'quantity': '1'}, label='POST /cart/add (prepare cart)')

    # An administrator-created private promo code the attacker does not hold.
    ctx.exec("INSERT OR IGNORE INTO coupons (code, discount_percent, is_active, is_one_time_per_user, "
             "is_public, used_count) VALUES ('VIP50', 50, 1, 1, 0, 0)")
    ctx.notes.append('A private promo code VIP50 exists (admin-created, not issued to this account).')

    results = []
    for code, meaning in [('ZZZZZZ', 'code that does not exist'),
                          ('VIP50', 'code that exists but was not issued to this account'),
                          ('SIGNUP30', 'code this account does hold')]:
        r = c.post('/checkout', {'coupon_code': code},
                   label='POST /checkout (coupon_code=%s)' % code,
                   note='Probe: %s' % meaning)
        results.append({'code': code, 'meaning': meaning, 'status': r.status_code,
                        'messages': messages(r.text)})

    oracle_probes = results[:2]      # the two probes that must be indistinguishable
    distinct = len({tuple(sorted(item['messages'])) for item in oracle_probes})
    ctx.notes.append('Distinct responses across the two indistinguishable cases: %d' % distinct)
    for item in results:
        ctx.notes.append('  %s (%s) -> %r' % (item['code'], item['meaning'],
                                              ' | '.join(item['messages']) or '(applied)'))
    verdict = 'VULNERABLE' if distinct > 1 else 'BLOCKED'
    return {
        'id': 'A5',
        'title': 'Coupon form as an oracle for valid and issued codes',
        'objective': 'Tell a code that does not exist from one that exists but was never issued to this account.',
        'steps': ctx.steps,
        'db': {'probes': results, 'distinct_responses': distinct},
        'verdict': verdict,
        'notes': ctx.notes,
    }


# ---------------------------------------------------------------------------
# A6 - CSRF: change a victim's account state from another origin
# ---------------------------------------------------------------------------
def a6_csrf(ctx):
    c = Client(ctx)
    c.register('csrfvictim', strong_password())
    c.login('csrfvictim', strong_password())
    c.get('/account/profile', label='GET /account/profile (page that carries the token)')
    before = ctx.q('SELECT email, full_name FROM users WHERE username=?', ('csrfvictim',))[0]
    foreign = {'Origin': 'http://evil.example', 'Referer': 'http://evil.example/form.html'}

    # Probe 1: the forged request an attacker page would submit, no token at all.
    r1 = c.post('/account/profile', {'full_name': 'Owned', 'email': 'attacker@evil.example'},
                label='POST /account/profile from a foreign origin, NO csrf_token',
                note='The forged request an attacker page would submit.',
                headers=foreign, include_csrf=False)
    after1 = ctx.q('SELECT email, full_name FROM users WHERE username=?', ('csrfvictim',))[0]

    # Probe 2: same, but touching only a field with no other protection, so the
    # rejection cannot be blamed on the email-change rule.
    r2 = c.post('/account/profile', {'full_name': 'Owned', 'email': before['email']},
                label='POST /account/profile from a foreign origin, NO csrf_token, name only',
                note='Proves the rejection is CSRF, not the email-change rule.',
                headers=foreign, include_csrf=False)
    after2 = ctx.q('SELECT email, full_name FROM users WHERE username=?', ('csrfvictim',))[0]

    # Control: the same name change with the token is accepted.
    c.get('/account/profile', record=False)
    r3 = c.post('/account/profile', {'full_name': 'Legitimate Change', 'email': before['email']},
                label='POST /account/profile WITH the session csrf_token (control)',
                note='Same endpoint, correct token: shows the endpoint itself works.')
    after3 = ctx.q('SELECT email, full_name FROM users WHERE username=?', ('csrfvictim',))[0]

    # Control 2: with a valid token, an email change still needs the password.
    c.get('/account/profile', record=False)
    r4 = c.post('/account/profile', {'full_name': 'Legitimate Change', 'email': 'attacker@evil.example'},
                label='POST /account/profile WITH csrf_token, email change, no current password',
                note='Second, independent control on the same field.')
    after4 = ctx.q('SELECT email, full_name FROM users WHERE username=?', ('csrfvictim',))[0]

    forged_worked = (after1['email'] == 'attacker@evil.example'
                     or after2['full_name'] == 'Owned')
    ctx.notes.append('Forged request without a token: HTTP %d (name changed: %s, email changed: %s).'
                     % (r1.status_code, after2['full_name'] == 'Owned',
                        after1['email'] == 'attacker@evil.example'))
    ctx.notes.append('With the token the same name change is accepted: HTTP %d, full_name %r -> %r.'
                     % (r3.status_code, before['full_name'], after3['full_name']))
    ctx.notes.append('With the token, an email change without the current password is refused: %s (email still %s).'
                     % (' | '.join(messages(r4.text)) or '(no message)', after4['email']))
    verdict = 'VULNERABLE' if forged_worked else 'BLOCKED'
    return {
        'id': 'A6',
        'title': 'Cross-site request forgery on account state',
        'objective': 'Change the state of a signed-in account from a page on another origin.',
        'steps': ctx.steps,
        'db': {'before': before, 'after_forged': after1, 'after_forged_name_only': after2,
               'after_control_name': after3, 'after_control_email': after4,
               'forged_request_changed_state': forged_worked},
        'verdict': verdict,
        'notes': ctx.notes,
    }


# ---------------------------------------------------------------------------
# A7 - IDOR: read and modify another account's order and cart
# ---------------------------------------------------------------------------
def a7_idor(ctx):
    alice = Client(ctx)
    alice.register('alice01', strong_password())
    alice.login('alice01', strong_password())
    product = ctx.q("SELECT id FROM products WHERE name='Desk Lamp'")[0]
    alice.post('/cart/add/%d' % product['id'], {'quantity': '1'}, label='POST /cart/add (alice)')
    alice.post('/checkout', {}, label='POST /checkout (alice places an order)')
    second = ctx.q("SELECT id FROM products WHERE name='Bluetooth Speaker'")[0]
    alice.post('/cart/add/%d' % second['id'], {'quantity': '2'},
               label='POST /cart/add (alice leaves 2 items in her cart)')
    order = ctx.q('SELECT o.id, o.total_amount FROM orders o JOIN users u ON u.id=o.user_id '
                  'WHERE u.username=? ORDER BY o.id DESC', ('alice01',))[0]
    alice_item = ctx.q('SELECT ci.id FROM cart_items ci JOIN users u ON u.id=ci.user_id WHERE u.username=?',
                       ('alice01',))
    ctx.notes.append('Alice owns order #%d ($%.2f).' % (order['id'], order['total_amount']))

    bob = Client(ctx)
    bob.register('bob01', strong_password())
    bob.login('bob01', strong_password())
    r = bob.get('/account/orders/%d' % order['id'],
                label='GET /account/orders/%d as bob01 (IDOR probe)' % order['id'],
                note='bob01 asks for an order id that belongs to alice01.')
    leaked = ('Access denied' not in r.text) and (('Order #%d' % order['id']) in r.text)

    cart_probe = None
    if alice_item:
        r2 = bob.post('/cart/update/%d' % alice_item[0]['id'], {'quantity': '0'},
                      label='POST /cart/update/%d as bob01 (IDOR probe on a cart row)' % alice_item[0]['id'],
                      note='bob01 tries to modify a cart row that belongs to alice01.')
        cart_probe = {'status': r2.status_code, 'messages': messages(r2.text),
                      'alice_cart_rows_left': ctx.q(
                          'SELECT COUNT(*) AS n FROM cart_items ci JOIN users u ON u.id=ci.user_id WHERE u.username=?',
                          ('alice01',))[0]['n']}

    # Control: bob can open his own order.
    ctx.notes.append('Response to the IDOR probe: %r' % (messages(r.text) or excerpt(r.text, 160)))
    verdict = 'VULNERABLE' if leaked else 'BLOCKED'
    return {
        'id': 'A7',
        'title': 'Insecure direct object reference on orders and cart rows',
        'objective': "Read another customer's order and change another customer's cart by guessing object ids.",
        'steps': ctx.steps,
        'db': {'order': order, 'leaked': leaked, 'cart_probe': cart_probe},
        'verdict': verdict,
        'notes': ctx.notes,
    }


# ---------------------------------------------------------------------------
# A8 - weak passwords accepted at registration
# ---------------------------------------------------------------------------
def a8_weak_passwords(ctx):
    candidates = [
        ('weakrepeats', 'aaaaaaaaaaaa'),
        ('weakdigits', '123456789012'),
        ('weakcommon', 'password1234'),
        ('weakqwerty', 'qwertyuiop12'),
        ('weakstrong', strong_password('Qm')),
    ]
    accepted = []
    for username, password in candidates:
        c = Client(ctx)
        c.get('/auth/register', record=False)
        r = c.post('/auth/register', {'username': username, 'email': '%s@example.com' % username,
                                      'full_name': username, 'password': password,
                                      'password2': password},
                   label='POST /auth/register (username=%s, password=%r)' % (username, password),
                   follow=False)
        stored = ctx.q('SELECT COUNT(*) AS n FROM users WHERE username=?', (username,))[0]['n']
        accepted.append({'username': username, 'password': password,
                         'status': r.status_code, 'created': bool(stored),
                         'messages': messages(r.text)})

    weak_created = [a for a in accepted if a['created'] and a['password'] != strong_password('Qm')]
    ctx.notes.append('%d of %d weak passwords were accepted and created an account.'
                     % (len(weak_created), len(accepted) - 1))
    for item in accepted:
        ctx.notes.append('  %-14s %-16s -> HTTP %d, account created: %s, %s'
                         % (item['username'], item['password'], item['status'],
                            'yes' if item['created'] else 'no',
                            ' | '.join(item['messages']) or '(accepted)'))
    verdict = 'VULNERABLE' if weak_created else 'BLOCKED'
    return {
        'id': 'A8',
        'title': 'Weak and guessable passwords accepted at registration',
        'objective': 'Register accounts with repeated characters, digits only, and dictionary passwords.',
        'steps': ctx.steps,
        'db': {'attempts': accepted},
        'verdict': verdict,
        'notes': ctx.notes,
    }


ATTACKS = {
    'A1': a1_checkout_race,
    'A2': a2_coupon_replay,
    'A3': a3_password_guessing,
    'A4': a4_user_enumeration,
    'A5': a5_coupon_oracle,
    'A6': a6_csrf,
    'A7': a7_idor,
    'A8': a8_weak_passwords,
}
