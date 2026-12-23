"""Shared plumbing for the per-attack scripts in audit/attacks/.

Every script in this folder is one attack, runnable on its own:

    python audit/attacks/lab1_price_tampering.py

By default a script attacks the instance you are already running: the one on
http://127.0.0.1:5000 with its own database at instance/secureshop.db, so the
run happens against the real application with the real data in it. The checks
read that database directly, which is how they can say what an attack changed.

The run leaves nothing behind: the test accounts it creates are deleted at the
end, together with their orders, cart rows and coupon grants, and the stock
counts and coupon counters it moved are put back. --keep-data skips that
cleanup if you want to look at the wreckage yourself.

Before it runs, a script asks you what to attack: which product, how many,
which coupon, which path. Every question shows the value it would use, so
pressing Enter keeps the run exactly as it is today.

    --yes                       do not ask; take the defaults shown in brackets
    (run_all.py asks before each attack and passes --no-ask on to here)

    --port 5001                 the instance is on another port
    --base-url http://host:5000  a different address
    --db-path path/to.db        a different database
    --isolated                  ignore the running instance and start a throwaway
                                copy of the project on a free port with a
                                temporary database instead

Every script prints a table and writes audit/evidence/<script>.json.
    --no-evidence               skip the JSON

Verdicts used by every script:

    BLOCKED   the attack was tried and did not work
    FINDING   the attack worked; the row says what to fix
    INFO      a neutral fact (for example, a header that only applies over HTTPS)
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
import uuid

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.dirname(HERE)
PROJECT = os.path.dirname(AUDIT)
EVIDENCE = os.path.join(AUDIT, 'evidence')

#: Where the project listens when it is started the ordinary way (python run.py).
DEFAULT_PORT = 5000

#: The database that instance uses, the one the checks read.
DEFAULT_DB = os.path.join(PROJECT, 'instance', 'secureshop.db')

UA = 'SecureShop-Attack-Script/1.0 (CET431 coursework)'
PASSWORD = 'Str0ng-Pass-77x'
ADMIN_PASSWORD = 'Admin1234'

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
CARD_RE = re.compile(r'class="card product-card')
ALERT_RE = re.compile(r'<div class="alert alert-[a-z]+[^"]*"[^>]*>(.*?)<button', re.S)
FIELD_RE = re.compile(r'<div class="text-danger small">(.*?)</div>', re.S)
AMOUNT_RE = re.compile(r'\$([0-9]+\.[0-9]{2})')
ERROR_SIGNATURES = ['sqlite3.', 'sqlalchemy', 'OperationalError', 'syntax error',
                    'no such column', 'no such table', 'Traceback (most recent call last)']

#: Set to 1 to make every script run without asking (run_all.py --no-ask does this).
NOASK_ENV = 'SECURESHOP_ATTACK_NOASK'

#: Flipped by run() when --yes is passed or there is no terminal to ask on.
ASK = True


def _stdin_is_tty():
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def ask(question, default, note='', cast=str):
    """Ask one question on the terminal and return the answer.

    Pressing Enter returns the default, so the run keeps the value the script
    shipped with. With --yes, or when nothing is attached to stdin, the default
    comes back straight away and nothing is asked.
    """
    if not ASK:
        return default
    shown = '' if default in (None, '', []) else ' [%s]' % _show(default)
    if note:
        print('  %s' % note)
    while True:
        try:
            answer = input('  %s%s: ' % (question, shown))
        except EOFError:
            print()
            return default
        answer = answer.strip()
        if not answer:
            return default
        try:
            return cast(answer)
        except (TypeError, ValueError):
            print('    %r does not fit here; press Enter for %s'
                  % (answer, _show(default)))


def _show(value):
    if isinstance(value, (list, tuple)):
        return ','.join(str(item) for item in value)
    return str(value)


def as_list(answer):
    """A comma-separated answer as a list, so a question can take several paths."""
    if isinstance(answer, (list, tuple)):
        return list(answer)
    return [part.strip() for part in str(answer).split(',') if part.strip()]


def ask_questions(specs):
    """Ask a list of (key, question, default, note, cast) and return the answers."""
    answers = {}
    for spec in specs:
        key, question, default = spec[0], spec[1], spec[2]
        note = spec[3] if len(spec) > 3 else ''
        cast = spec[4] if len(spec) > 4 else str
        answers[key] = ask(question, default, note, cast)
    return answers


# ---------------------------------------------------------------------------
# server
# ---------------------------------------------------------------------------
def _wait_for_port(port, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def reachable(base_url):
    """Is something answering HTTP on that address right now?"""
    try:
        with urllib.request.urlopen(base_url + '/', timeout=3) as response:
            return response.status == 200
    except Exception:
        return False


def start_server(port):
    """Start the project on a fresh database. Returns (process, db_path, log_path)."""
    workdir = tempfile.mkdtemp(prefix='secureshop-attack-')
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
    if not _wait_for_port(port):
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


class Throttled(Exception):
    """The app's rate limiter answered 429 while the script was setting up.

    That is the defence working, not a fault in the script: a full run of every
    script from one address gets here after about ten sign-ins or
    registrations. The counter lives in the server process, so restarting the
    app clears it.
    """


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
class Client:
    """One browser session: cookies, CSRF token, and the two forms every script needs."""

    def __init__(self, base_url):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        self.session.headers['User-Agent'] = UA
        self.csrf = None

    def get(self, path, headers=None, **kwargs):
        response = self.session.get(self.base_url + path, timeout=30,
                                    headers=headers or {}, **kwargs)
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


def field_errors(html):
    return [re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', raw)).strip()
            for raw in FIELD_RE.findall(html)]


def messages(html):
    """Everything the page says: flashed messages plus field-level form errors."""
    return alerts(html) + field_errors(html)


def cards(html):
    return len(CARD_RE.findall(html))


def amounts(html):
    return [float(value) for value in AMOUNT_RE.findall(html)]


def cart_total(html):
    """The cart's own total, not the credit badge in the navbar."""
    match = re.search(r'Total:</td>\s*<td[^>]*>\$([0-9.]+)', html)
    return float(match.group(1)) if match else None


def leaked_errors(text):
    lowered = text.lower()
    return [signature for signature in ERROR_SIGNATURES if signature.lower() in lowered]


# ---------------------------------------------------------------------------
# the object a script receives
# ---------------------------------------------------------------------------
class Attack:
    def __init__(self, base_url, db_path):
        self.base_url = base_url
        self.db_path = db_path
        self.results = []
        #: Accounts this run created, deleted again at the end.
        self.created = []
        #: Extra rows the script made and wants removed: (sql, args) pairs.
        self.extra_cleanup = []
        #: Products and coupons as they were before the run, put back afterwards.
        self.snapshot = None
        self.cleaned = None
        #: What this run was told to attack: the answers to the questions.
        self.answers = {}

    def client(self):
        return Client(self.base_url)

    def unique(self, base):
        """A username that cannot already exist, so a run never collides with real data."""
        return '%s_%s' % (base, uuid.uuid4().hex[:6])

    def track(self, username):
        """Remember an account so cleanup removes it."""
        if username not in self.created:
            self.created.append(username)
        return username

    def account(self, client, base, password=PASSWORD, login=True):
        """Register a fresh account for this run, sign it in, and return its username."""
        for _attempt in range(8):
            name = self.unique(base)
            response = client.register(name, password=password)
            if response.status_code == 429 or 'Too many attempts' in response.text:
                raise Throttled('registration answered 429: the per-address registration '
                                'limit is active')
            if 'Registration successful' in response.text:
                self.track(name)
                if login:
                    self.sign_in(client, name, password)
                return name
        raise SystemExit('could not register a test account named like %r on %s: the '
                         'registration form refused every attempt'
                         % (base, self.base_url))

    def sign_in(self, client, username, password=PASSWORD):
        """Sign in, and say plainly when the limiter, not the form, answered."""
        response = client.login(username, password)
        if response.status_code == 429 or 'Too many attempts' in response.text:
            raise Throttled('sign-in answered 429: the per-address sign-in limit is active')
        return response

    def note_cleanup(self, sql, args=()):
        """Register a row this script created that cleanup should delete."""
        self.extra_cleanup.append((sql, args))

    def db(self, sql, args=()):
        if not self.db_path:
            raise SystemExit('This check reads the database. Start the project once so it '
                             'creates instance/secureshop.db, or pass --db-path for the '
                             'database your instance uses, or run with --isolated.')
        import sqlite3
        connection = sqlite3.connect(self.db_path, timeout=10)
        try:
            connection.row_factory = sqlite3.Row
            return [dict(row) for row in connection.execute(sql, args).fetchall()]
        finally:
            connection.close()

    def check(self, check_id, name, verdict, detail, fix='', response=None, payload='',
              method='GET', path=''):
        self.results.append({
            'id': check_id,
            'name': name,
            'verdict': verdict,
            'detail': detail,
            'fix': fix,
            'payload': payload,
            'method': method,
            'path': path,
            'status': response.status_code if response is not None else None,
        })
        return self.results[-1]

    # small shorthands
    def blocked(self, check_id, name, detail, **kwargs):
        return self.check(check_id, name, 'BLOCKED', detail, **kwargs)

    def finding(self, check_id, name, detail, fix='', **kwargs):
        return self.check(check_id, name, 'FINDING', detail, fix=fix, **kwargs)

    def info(self, check_id, name, detail, **kwargs):
        return self.check(check_id, name, 'INFO', detail, **kwargs)

    def absent(self, check_id, name, detail, **kwargs):
        return self.check(check_id, name, 'BLOCKED', detail, **kwargs)


# ---------------------------------------------------------------------------
# leaving the database as it was found
# ---------------------------------------------------------------------------
def _tables(connection):
    return {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}


def snapshot(db_path):
    """Products and coupons as they are now, so the run can put them back."""
    if not db_path or not os.path.exists(db_path):
        return None
    import sqlite3
    connection = sqlite3.connect(db_path, timeout=15)
    try:
        connection.row_factory = sqlite3.Row
        return {
            'products': [dict(row) for row in connection.execute('SELECT * FROM products')],
            'coupons': [dict(row) for row in connection.execute('SELECT * FROM coupons')],
            'session_tokens': ([row['id'] for row in
                                connection.execute('SELECT id FROM session_tokens')]
                               if 'session_tokens' in _tables(connection) else []),
        }
    finally:
        connection.close()


def cleanup(attack):
    """Undo what the run wrote: test accounts, their rows, and moved stock."""
    if not attack.db_path or not os.path.exists(attack.db_path):
        return None
    import sqlite3
    connection = sqlite3.connect(attack.db_path, timeout=20)
    report = {'accounts': 0, 'orders': 0, 'products': 0, 'coupons': 0, 'restored': 0}
    try:
        connection.row_factory = sqlite3.Row
        tables = _tables(connection)
        for name in attack.created:
            row = connection.execute('SELECT id FROM users WHERE username=?', (name,)).fetchone()
            if row is None:
                continue
            user_id = row['id']
            order_ids = [r['id'] for r in connection.execute(
                'SELECT id FROM orders WHERE user_id=?', (user_id,))]
            for order_id in order_ids:
                connection.execute('DELETE FROM order_items WHERE order_id=?', (order_id,))
                connection.execute('DELETE FROM coupon_redemptions WHERE order_id=?', (order_id,))
            connection.execute('DELETE FROM orders WHERE user_id=?', (user_id,))
            connection.execute('DELETE FROM cart_items WHERE user_id=?', (user_id,))
            connection.execute('DELETE FROM user_coupons WHERE user_id=?', (user_id,))
            connection.execute('DELETE FROM coupon_redemptions WHERE user_id=?', (user_id,))
            if 'session_tokens' in tables:
                connection.execute('DELETE FROM session_tokens WHERE user_id=?', (user_id,))
            connection.execute('DELETE FROM users WHERE id=?', (user_id,))
            report['accounts'] += 1
            report['orders'] += len(order_ids)

        for sql, args in attack.extra_cleanup:
            connection.execute(sql, args)

        if attack.snapshot:
            # Sign-ins the run made itself, the administrator's included, are
            # session rows that did not exist before it started.
            keep_tokens = set(attack.snapshot.get('session_tokens', []))
            if 'session_tokens' in tables:
                for row in connection.execute('SELECT id FROM session_tokens').fetchall():
                    if row['id'] not in keep_tokens:
                        connection.execute('DELETE FROM session_tokens WHERE id=?', (row['id'],))
            keep_products = {row['id'] for row in attack.snapshot['products']}
            for row in connection.execute('SELECT id FROM products').fetchall():
                if row['id'] in keep_products:
                    continue
                connection.execute('DELETE FROM cart_items WHERE product_id=?', (row['id'],))
                connection.execute('DELETE FROM order_items WHERE product_id=?', (row['id'],))
                connection.execute('DELETE FROM products WHERE id=?', (row['id'],))
                report['products'] += 1
            keep_coupons = {row['id'] for row in attack.snapshot['coupons']}
            for row in connection.execute('SELECT id FROM coupons').fetchall():
                if row['id'] in keep_coupons:
                    continue
                connection.execute('DELETE FROM user_coupons WHERE coupon_id=?', (row['id'],))
                connection.execute('DELETE FROM coupon_redemptions WHERE coupon_id=?', (row['id'],))
                connection.execute('DELETE FROM coupons WHERE id=?', (row['id'],))
                report['coupons'] += 1
            # stock, price, is_active, used_count: whatever the attacks moved
            for table in ('products', 'coupons'):
                for row in attack.snapshot[table]:
                    columns = [column for column in row if column != 'id']
                    connection.execute(
                        'UPDATE %s SET %s WHERE id=?'
                        % (table, ', '.join('%s=?' % column for column in columns)),
                        [row[column] for column in columns] + [row['id']])
                    report['restored'] += 1
        connection.commit()
    finally:
        connection.close()
    return report


def _describe_cleanup(report):
    if not report:
        return None
    parts = []
    if report['accounts']:
        parts.append('%d test account(s)' % report['accounts'])
    if report['orders']:
        parts.append('%d order(s) they made' % report['orders'])
    if report['products']:
        parts.append('%d product(s) they added' % report['products'])
    if report['coupons']:
        parts.append('%d coupon(s) they added' % report['coupons'])
    if report['restored']:
        parts.append('stock and coupon counters put back')
    return ', '.join(parts) if parts else 'nothing to undo'


# ---------------------------------------------------------------------------
# entry point used by every script
# ---------------------------------------------------------------------------
def run(name, lab, title, attack_function, questions=()):
    parser = argparse.ArgumentParser(description=title)
    parser.add_argument('--yes', action='store_true',
                        help='do not ask what to attack; use the defaults in brackets')
    parser.add_argument('--port', type=int,
                        help='port the instance listens on (default %d)' % DEFAULT_PORT)
    parser.add_argument('--base-url', help='address of the instance, if not '
                                           'http://127.0.0.1:%d' % DEFAULT_PORT)
    parser.add_argument('--db-path',
                        help="the database that instance uses "
                             "(default instance/secureshop.db)")
    parser.add_argument('--isolated', action='store_true',
                        help='start a throwaway copy of the project on a free port with a '
                             'temporary database instead of using the running instance')
    parser.add_argument('--keep-data', action='store_true',
                        help='leave the test accounts and orders this run created')
    parser.add_argument('--no-evidence', action='store_true')
    args = parser.parse_args()

    global ASK
    ASK = bool(questions) and not args.yes and not os.environ.get(NOASK_ENV) \
        and _stdin_is_tty()

    print('%s\n%s\n' % (title, '=' * len(title)))

    answers = {}
    if questions:
        if ASK:
            print('What should this script attack? Press Enter to keep the value in '
                  'brackets.\n')
            answers = ask_questions(questions)
            print('\nattacking with: %s\n'
                  % ', '.join('%s=%s' % (key, _show(value))
                              for key, value in answers.items()))
        else:
            answers = ask_questions(questions)
            print('not asking (--yes or no terminal): using the defaults: %s\n'
                  % ', '.join('%s=%s' % (key, _show(value))
                              for key, value in answers.items()))

    process = None
    if args.isolated:
        port = args.port or free_port()
        base_url = 'http://127.0.0.1:%d' % port
        print('starting a throwaway copy of the project on a temporary database at %s ...'
              % base_url)
        process, db_path, _log = start_server(port)
        print('nothing outside that copy is touched.\n')
    else:
        base_url = (args.base_url
                    or 'http://127.0.0.1:%d' % (args.port or DEFAULT_PORT)).rstrip('/')
        db_path = args.db_path or DEFAULT_DB
        if not reachable(base_url):
            raise SystemExit(
                'Nothing answers at %s.\n\n'
                'Start the project first:\n'
                '    python run.py\n'
                'and leave it running while the script works, or run this script with\n'
                '    --isolated\n'
                'to attack a throwaway copy on a temporary database instead.'
                % base_url)
        if not os.path.exists(db_path):
            raise SystemExit(
                'No database at %s.\n\n'
                'Start the project once so it creates it, or pass --db-path with the\n'
                'database your instance uses.' % db_path)
        shown = os.path.relpath(db_path, PROJECT) if db_path.startswith(PROJECT) else db_path
        print('target:   %s   (the instance you are running)' % base_url)
        print('database: %s' % shown)
        print('this run writes test accounts and orders into that database, then removes\n'
              'them again unless you pass --keep-data.\n')

    attack = Attack(base_url, db_path)
    attack.answers = answers
    attack.snapshot = snapshot(db_path)
    throttled = None
    try:
        attack_function(attack)
    except Throttled as blocked:
        throttled = str(blocked)
        attack.info('T0', 'the rate limiter answered 429', str(blocked))
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        if not args.isolated and not args.keep_data:
            attack.cleaned = cleanup(attack)

    print()
    for result in attack.results:
        print('%-5s %-40s %-9s %s'
              % (result['id'], result['name'][:40], result['verdict'],
                 result['detail'][:90]))
        if result['verdict'] == 'FINDING' and result.get('fix'):
            print('      fix: %s' % result['fix'])

    counts = {}
    for result in attack.results:
        counts[result['verdict']] = counts.get(result['verdict'], 0) + 1
    print('\n%d checks: %s' % (len(attack.results),
                               ', '.join('%d %s' % (value, key)
                                         for key, value in sorted(counts.items()))))
    vulnerable = counts.get('FINDING', 0)
    print('result: %s' % ('%d FINDING, see the fix lines above' % vulnerable if vulnerable
                          else 'BLOCKED, nothing got through'))
    if throttled:
        print('\nStopped early: %s.' % throttled)
        print("That is the app's own limiter doing its job (lab3_brute_force is the script "
              "that proves it).")
        print('Restart the app (Ctrl-C, then python run.py) to clear its in-process '
              'counters, or wait 15 minutes, then run this script again.')

    if not args.isolated:
        if args.keep_data:
            print('left in %s: %d test account(s), as asked (--keep-data)'
                  % (os.path.basename(db_path), len(attack.created)))
        else:
            print('cleaned up: %s' % _describe_cleanup(attack.cleaned))

    if not args.no_evidence:
        os.makedirs(EVIDENCE, exist_ok=True)
        payload = {
            'script': name,
            'lab': lab,
            'title': title,
            'target': base_url,
            'database': db_path,
            'mode': 'isolated copy' if args.isolated else 'running instance',
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
            'checks': attack.results,
            'summary': counts,
        }
        out = os.path.join(EVIDENCE, name + '.json')
        with open(out, 'w', encoding='utf-8') as handle:
            json.dump(payload, handle, indent=1)
        print('evidence: %s' % os.path.relpath(out, PROJECT))

    if throttled:
        return 2
    return 1 if vulnerable else 0
