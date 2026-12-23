"""CSRF: change a signed-in account from a page on another origin.

Lab 5 lists it by name; the project uses Flask-WTF, so every form should carry a
token and CSRFProtect should reject a POST without one. The script sends the
forged request an attacker page would send, then the same request with the real
token as a control.

Run:
    python audit/attacks/csrf.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import run

QUESTIONS = [
    ('form_path', 'which form should the forged request target?', '/account/profile', ''),
    ('full_name', 'what full_name should the forged request send?', 'Owned', ''),
    ('email', 'what email should the forged request send?', 'attacker@evil.example', ''),
    ('get_path', 'which state-changing path should the GET test call?',
     '/cart/add/5?quantity=1', 'a route that should only accept POST'),
]

FOREIGN = {'Origin': 'http://evil.example', 'Referer': 'http://evil.example/form.html'}


def attack(app):
    answers = app.answers
    form_path = answers['form_path']
    forged_name = answers['full_name']
    forged_email = answers['email']
    get_path = answers['get_path']

    victim = app.client()
    ivan = app.account(victim, 'ivan')
    victim.get('/account/profile')
    before = app.db('SELECT email, full_name FROM users WHERE username=?', (ivan,))[0]

    # 1. the forged request: no token, foreign origin
    response = victim.post(form_path,
                           {'full_name': forged_name, 'email': forged_email},
                           headers=FOREIGN, follow=False)
    after = app.db('SELECT email, full_name FROM users WHERE username=?', (ivan,))[0]
    changed = (after['email'] != before['email'] or after['full_name'] != before['full_name'])
    if changed:
        app.finding('R1', 'forged profile update from another origin',
                    'the change went through with HTTP %d' % response.status_code,
                    fix='keep CSRFProtect on and every state-changing form a Flask-WTF form',
                    response=response, payload='full_name=%s&email=%s' % (forged_name, forged_email),
                    method='POST', path=form_path)
    else:
        app.blocked('R1', 'forged profile update from another origin',
                    'HTTP %d, nothing changed: the token is required'
                    % response.status_code, response=response,
                    payload='full_name=%s&email=%s' % (forged_name, forged_email),
                    method='POST', path=form_path)

    # 2. a state change over GET
    get_response = victim.get(get_path, allow_redirects=False)
    rows = app.db("SELECT COUNT(*) AS n FROM cart_items ci JOIN users u ON u.id=ci.user_id "
                  "WHERE u.username=?", (ivan,))[0]['n']
    if get_response.status_code == 200 and rows:
        app.finding('R2', 'state change over GET',
                    'GET %s added a cart row' % get_path,
                    fix='accept only POST for anything that changes data',
                    response=get_response, method='GET', path=get_path)
    else:
        app.blocked('R2', 'state change over GET',
                    'HTTP %d and no cart row: the route is POST-only'
                    % get_response.status_code, response=get_response, method='GET',
                    path=get_path)

    # 3. the cookie attributes that back the token up
    cookie_header = victim.session.headers.get('Cookie', '')
    login = app.client()
    login_response = app.sign_in(login, ivan)
    set_cookie = login_response.headers.get('Set-Cookie', '')
    same_site = 'SameSite=Lax' in set_cookie or 'SameSite=Strict' in set_cookie
    (app.blocked if same_site else app.finding)(
        'R3', 'session cookie SameSite',
        'SameSite is set: %s' % ('Lax' if 'SameSite=Lax' in set_cookie else
                                 ('Strict' if 'SameSite=Strict' in set_cookie else 'no')),
        fix='set SESSION_COOKIE_SAMESITE=Lax or Strict (config.py does this)',
        response=login_response, method='POST', path='/auth/login')


if __name__ == '__main__':
    sys.exit(run('csrf', 'Lab 5', 'CSRF: a forged request from another origin', attack,
                 questions=QUESTIONS))
