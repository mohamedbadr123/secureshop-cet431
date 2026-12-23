"""Security headers, server version and debug traces.

Lab 9 lists "missing security headers", "server version disclosure" and "debug
mode" as separate findings. This script checks all three on a live response, and
looks for a traceback where an error page should be.

Run:
    python audit/attacks/security_headers.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import requests

from common import UA, as_list, leaked_errors, run

QUESTIONS = [
    ('page', 'which page should the header check request?', '/', ''),
    ('console_paths', 'which debug paths should it probe?', ['/console', '/product/999999'],
     'comma-separated; the second one is a 404 page, checked for a traceback'),
]

WANTED = ['X-Frame-Options', 'X-Content-Type-Options', 'Content-Security-Policy',
          'Referrer-Policy', 'Permissions-Policy']


def attack(app):
    answers = app.answers
    path = answers['page']
    probes = as_list(answers['console_paths'])
    console_path = probes[0] if probes else '/console'
    error_path = probes[1] if len(probes) > 1 else '/product/999999'

    page = requests.get(app.base_url + path, timeout=20, headers={'User-Agent': UA})
    present = [name for name in WANTED if name in page.headers]
    missing = [name for name in WANTED if name not in page.headers]

    if missing:
        app.finding('H1', 'security headers',
                    '%d of %d present, missing: %s'
                    % (len(present), len(WANTED), ', '.join(missing)),
                    fix='send the missing headers from an after_request hook '
                        '(app/__init__.py sets all five)',
                    response=page, method='GET', path=path)
    else:
        app.blocked('H1', 'security headers',
                    'all %d present: %s' % (len(WANTED), ', '.join(present)),
                    response=page, method='GET', path=path)

    server = page.headers.get('Server', '(none)')
    leaks_version = any(word in server for word in ('Werkzeug', 'Python', 'Flask'))
    if leaks_version:
        app.finding('H2', 'server version disclosure',
                    'Server: %s' % server,
                    fix='put the app behind a WSGI server and a proxy that do not send their '
                        'versions, and never run the development server in production',
                    response=page, method='GET', path=path)
    else:
        app.blocked('H2', 'server version disclosure', 'Server: %s' % server,
                    response=page, method='GET', path=path)

    # debug console and tracebacks
    console = requests.get(app.base_url + console_path, timeout=20,
                           headers={'User-Agent': UA})
    error_page = requests.get(app.base_url + error_path, timeout=20,
                              headers={'User-Agent': UA})
    trace = leaked_errors(error_page.text) + leaked_errors(console.text)
    if console.status_code == 200 or trace:
        app.finding('H3', 'debug traces or an interactive console',
                    'console HTTP %d; error text found: %s'
                    % (console.status_code, ', '.join(trace) or 'none'),
                    fix='keep debug off (run.py refuses the debugger off loopback) and return '
                        'plain error pages',
                    response=error_page, method='GET', path=console_path)
    else:
        app.blocked('H3', 'debug traces or an interactive console',
                    'no console (%d) and no traceback in the 404 page' % console.status_code,
                    response=error_page, method='GET', path=console_path)

    # HSTS only applies over HTTPS, so over plain HTTP it is not a finding
    hsts = page.headers.get('Strict-Transport-Security')
    app.info('H4', 'HSTS',
             'present: %s (only sent over HTTPS; over plain HTTP there is nothing to check)'
             % hsts if hsts else 'not sent over plain HTTP, which is correct; it is added when '
             'request.is_secure is true', response=page, method='GET', path=path)


if __name__ == '__main__':
    sys.exit(run('security_headers', 'Lab 9',
                 'Security headers, server version and debug traces', attack,
                 questions=QUESTIONS))
