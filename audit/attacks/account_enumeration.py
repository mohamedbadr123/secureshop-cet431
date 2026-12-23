"""Account enumeration: does registration tell you who already has an account?

This is finding A4 from my report. Registration has to check the username and the
email; the question is whether it says which one collided.

Run:
    python audit/attacks/account_enumeration.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Throttled, messages, run

QUESTIONS = [
    ('missing_user', 'which username should the sign-in form be asked for that does not exist?',
     'nosuchuser', 'the answer to this is compared with the answer for an account that does'),
    ('domain', 'which email domain should the registration tests use?', 'example.com', ''),
]


def register(app, username, email):
    client = app.client()
    client.get('/auth/register')
    response = client.post('/auth/register', {
        'username': username, 'email': email, 'full_name': 'X',
        'password': 'Str0ng-Pass-77x', 'password2': 'Str0ng-Pass-77x'}, follow=False)
    if response.status_code == 429 or 'Too many attempts' in response.text:
        raise Throttled('registration answered 429: the per-address registration '
                        'limit is active')
    return response


def attack(app):
    answers = app.answers
    missing_user = answers['missing_user']
    domain = answers['domain']

    known = app.unique('knownuser')
    known_mail = '%s@%s' % (known, domain)
    register(app, known, known_mail)
    app.track(known)

    fresh_name = app.unique('freshuser')
    fresh_mail = '%s@%s' % (fresh_name, domain)
    app.track(fresh_name)

    existing_name = register(app, known, '%s@%s' % (app.unique('fresh1'), domain))
    existing_mail = register(app, fresh_name, known_mail)
    fresh = register(app, fresh_name, fresh_mail)

    def message(response):
        return ' | '.join(messages(response.text)) or '(accepted)'

    name_message = message(existing_name)
    mail_message = message(existing_mail)
    distinguishable = name_message != mail_message

    if distinguishable:
        app.finding('N1', 'registration says which field collided',
                    'username: %r, email: %r' % (name_message[:60], mail_message[:60]),
                    fix='return one message for both cases ("that username or email is already '
                        'registered") and keep it in one constant',
                    response=existing_name, payload='username=%s' % known,
                    method='POST', path='/auth/register')
    else:
        app.blocked('N1', 'registration says which field collided',
                    'both collisions answer %r' % name_message[:70],
                    response=existing_name, payload='username=%s' % known,
                    method='POST', path='/auth/register')

    app.blocked('N2', 'the control: a fresh pair is accepted',
                'HTTP %d for a username and email that were free' % fresh.status_code,
                response=fresh, method='POST', path='/auth/register')

    # the sign-in form must not answer differently for a missing account either
    client = app.client()
    client.get('/auth/login')
    missing = client.post('/auth/login', {'username': missing_user, 'password': 'x'},
                          follow=False)
    wrong = client.post('/auth/login', {'username': known, 'password': 'x'},
                        follow=False)
    if missing.status_code != wrong.status_code:
        app.finding('N3', 'sign-in differs for a missing account',
                    'HTTP %d for a missing account, %d for a wrong password'
                    % (missing.status_code, wrong.status_code),
                    fix='use one message and one status for both cases',
                    response=missing, method='POST', path='/auth/login')
    else:
        app.blocked('N3', 'sign-in differs for a missing account',
                    'both answer HTTP %d with the same message' % missing.status_code,
                    response=missing, method='POST', path='/auth/login')


if __name__ == '__main__':
    sys.exit(run('account_enumeration', 'Report 1, A4',
                 'Account enumeration at registration and sign-in', attack,
                 questions=QUESTIONS))
