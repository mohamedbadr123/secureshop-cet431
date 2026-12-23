"""Cookie flags, and whether the session really dies at logout.

Lab 9 is about missing protections; this is the cookie half of it. The script
reads the Set-Cookie header on sign-in, then logs out and tries the old cookie
again. A cookie that still works after logout is a finding, and so is a session
cookie without HttpOnly or SameSite.

Run:
    python audit/attacks/cookie_flags.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import requests

from common import UA, run

QUESTIONS = [
    ('account_path', 'which signed-in page should the old cookie try after logout?',
     '/account/', 'the replay must be refused for the run to count as blocked'),
]


def attack(app):
    account_path = app.answers['account_path']

    user = app.client()
    karl = app.account(user, 'karl', login=False)
    login = app.sign_in(user, karl)
    set_cookie = login.headers.get('Set-Cookie', '')
    cookie = user.session.cookies.get('session')

    flags = {
        'HttpOnly': 'HttpOnly' in set_cookie,
        'SameSite': 'SameSite=' in set_cookie,
        'Secure': 'Secure' in set_cookie,
    }

    for name in ('HttpOnly', 'SameSite'):
        if flags[name]:
            app.blocked('K-%s' % name, '%s on the session cookie' % name,
                        'present in the Set-Cookie header', response=login,
                        method='POST', path='/auth/login')
        else:
            app.finding('K-%s' % name, '%s on the session cookie' % name,
                        'missing from the Set-Cookie header',
                        fix='set SESSION_COOKIE_HTTPONLY and SESSION_COOKIE_SAMESITE in '
                            'config.py',
                        response=login, method='POST', path='/auth/login')

    if flags['Secure']:
        app.blocked('K-Secure', 'Secure flag on the session cookie',
                    'present', response=login, method='POST', path='/auth/login')
    else:
        app.info('K-Secure', 'Secure flag on the session cookie',
                 'not set, which is expected over plain HTTP: the flag is switched on with '
                 'SESSION_COOKIE_SECURE=true when the app runs behind HTTPS',
                 response=login, method='POST', path='/auth/login')

    # logout, then try the old cookie
    user.get('/')
    logout = user.post('/auth/logout', {})
    replay = requests.Session()
    replay.cookies.set('session', cookie)
    response = replay.get(app.base_url + account_path, allow_redirects=False,
                          headers={'User-Agent': UA})
    if response.status_code == 200:
        app.finding('K-logout', 'the session survives logout',
                    'the old cookie still opens /account/',
                    fix='logout clears the browser copy, but the cookie is a signed client-side '
                        'session, so a copy taken before logout stays valid until it expires. '
                        'Move to a server-side session store (or a session id that logout '
                        'revokes) if that matters',
                    response=response, method='POST', path='/auth/logout')
    else:
        app.blocked('K-logout', 'the session survives logout',
                    'HTTP %d with the old cookie: the session is gone'
                    % response.status_code, response=response, method='POST',
                    path='/auth/logout')


if __name__ == '__main__':
    sys.exit(run('cookie_flags', 'Lab 9', 'Cookie flags and logout', attack,
                 questions=QUESTIONS))
