"""Cookie tampering: change the values the server trusts in the cookie.

Lab 3.1, "2FA broken logic". The lab changes verify=wiener to verify=carlos in the
cookie and the server believes it. This project has no 2FA, so the equivalent is
the session cookie itself: if it is signed, any change is rejected; if the app
also reads a plain user_id or is_admin cookie, that is a finding on its own.

What this script does
    - changes one character of the session cookie and asks for /account/
    - adds user_id=1, is_admin=1 and verify=admin cookies next to it
    - checks which user the server thinks it is talking to

Run:
    python audit/attacks/lab3_cookie_tampering.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import requests

from common import UA, run

QUESTIONS = [
    ('characters', 'how many characters at the end of the session cookie should be changed?', '6',
     'the cookie is signed, so one changed character should be enough'),
    ('account_path', 'which signed-in page should the tampered cookie try?', '/account/', ''),
    ('admin_path', 'which admin page should the plain-cookie probe try?', '/admin/', ''),
]


def attack(app):
    answers = app.answers
    characters = int(answers['characters'])
    account_path = answers['account_path']
    admin_path = answers['admin_path']

    victim = app.client()
    app.account(victim, 'carol')
    cookie = victim.session.cookies.get('session')

    characters = max(1, min(characters, len(cookie) - 1))
    replacement = 'a' * characters
    if cookie.endswith(replacement):
        replacement = 'b' * characters
    tampered = cookie[:-characters] + replacement
    probe = requests.Session()
    probe.cookies.set('session', tampered)
    response = probe.get(app.base_url + account_path, allow_redirects=False,
                         headers={'User-Agent': UA})
    if response.status_code == 200:
        app.finding('T1', 'tampered session cookie accepted',
                    'a change to %d characters of the cookie still opened %s'
                    % (characters, account_path),
                    fix='sign the session cookie with a server-side key and keep it out of the '
                        'client\'s control (Flask does this; a SECRET_KEY must never ship)',
                    response=response,
                    payload='session=<%d characters changed>' % characters,
                    method='GET', path=account_path)
    else:
        app.blocked('T1', 'tampered session cookie accepted',
                    'HTTP %d, redirected to %s: the cookie is signed'
                    % (response.status_code, response.headers.get('Location', 'n/a')),
                    response=response, payload='session=<one character changed>',
                    method='GET', path=account_path)

    # plain cookies the app might trust
    forged = requests.Session()
    forged.cookies.set('session', cookie)
    forged.cookies.set('user_id', '1')
    forged.cookies.set('is_admin', '1')
    forged.cookies.set('verify', 'admin')
    response = forged.get(app.base_url + admin_path, allow_redirects=False,
                          headers={'User-Agent': UA})
    if response.status_code == 200:
        app.finding('T2', 'role taken from a plain cookie',
                    'is_admin=1 in a cookie was enough to open %s' % admin_path,
                    fix='keep the role in the server-side session, never in a cookie the '
                        'client can set',
                    response=response, payload='user_id=1&is_admin=1&verify=admin',
                    method='GET', path=admin_path)
    else:
        app.blocked('T2', 'role taken from a plain cookie',
                    'HTTP %d: the extra cookies are ignored, identity comes from the session'
                    % response.status_code, response=response,
                    payload='user_id=1&is_admin=1&verify=admin', method='GET', path=admin_path)

    # the same session, unmodified, still works: the control for the two probes above
    response = victim.get(account_path, allow_redirects=False)
    app.info('T3', 'the unmodified session still works',
             'HTTP %d, so the rejections above are the signature check and not a broken login'
             % response.status_code, response=response, method='GET', path=account_path)


if __name__ == '__main__':
    sys.exit(run('lab3_cookie_tampering', 'Lab 3.1',
                 'Cookie tampering: verify / user_id / is_admin', attack,
                 questions=QUESTIONS))
