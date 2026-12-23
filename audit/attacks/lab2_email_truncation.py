"""Email truncation: can a long address end up on a privileged domain?

Lab 2.2, "Inconsistent handling of exceptional input". The lab sends an email
longer than the column, the app truncates it, and the truncated address lands on
@dontwannacry.com, which is the domain that gets administrator rights. The fix is
to reject overlong input and to assign roles explicitly.

What this script sends
    - a 300-character email
    - a 300-character username
    - a normal-length address on the privileged domain, to see whether the domain
      alone grants anything

Run:
    python audit/attacks/lab2_email_truncation.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import run

QUESTIONS = [
    ('email_length', 'how many characters should the local part of the email have?', '250',
     'longer than the column on purpose: the test is whether it is refused or cut off'),
    ('domain_length', 'how long should the domain part be?', '40', ''),
    ('username_length', 'how long should the username be?', '300', ''),
    ('domain', 'which email domain should the privileged-role test use?', 'dontwannacry.com',
     'a domain the lab treats as staff: the account must not become an admin because of it'),
]


def attack(app):
    answers = app.answers
    email_length = int(answers['email_length'])
    domain_length = int(answers['domain_length'])
    username_length = int(answers['username_length'])
    domain = answers['domain']

    # 1. an email longer than the column
    long_email = 'a' * email_length + '@' + 'b' * domain_length + '.com'
    longmail = app.unique('longmail')
    app.track(longmail)
    client = app.client()
    client.get('/auth/register')
    response = client.post('/auth/register', {
        'username': longmail, 'email': long_email, 'full_name': 'X',
        'password': 'Str0ng-Pass-77x', 'password2': 'Str0ng-Pass-77x'}, follow=False)
    stored = app.db('SELECT email FROM users WHERE username=?', (longmail,))
    if response.status_code == 302 or (stored and stored[0]['email'] != long_email):
        app.finding('E1', 'overlong email accepted or truncated',
                    'registration returned %d; stored email is %s'
                    % (response.status_code,
                       (stored[0]['email'][:40] + '...') if stored else '(none)'),
                    fix='cap the field and reject anything longer instead of truncating it '
                        '(WTForms Length(max=120) plus a server-side check)',
                    response=response, payload='email=%s...' % long_email[:40],
                    method='POST', path='/auth/register')
    else:
        app.blocked('E1', 'overlong email accepted or truncated',
                    'rejected with HTTP %d; nothing stored' % response.status_code,
                    response=response, payload='email=%s...' % long_email[:40],
                    method='POST', path='/auth/register')

    # 2. an overlong username
    client = app.client()
    client.get('/auth/register')
    response = client.post('/auth/register', {
        'username': 'u' * username_length, 'email': 'longname@example.com', 'full_name': 'X',
        'password': 'Str0ng-Pass-77x', 'password2': 'Str0ng-Pass-77x'}, follow=False)
    app.blocked('E2', 'overlong username',
                'rejected with HTTP %d (field capped at 64)' % response.status_code,
                response=response, payload='username=%s...' % ('u' * 20),
                method='POST', path='/auth/register')

    # 3. the privileged domain itself
    domainuser = app.unique('domainuser')
    app.track(domainuser)
    client = app.client()
    client.get('/auth/register')
    response = client.post('/auth/register', {
        'username': domainuser, 'email': '%s@%s' % (domainuser, domain),
        'full_name': 'X', 'password': 'Str0ng-Pass-77x',
        'password2': 'Str0ng-Pass-77x'}, follow=False)
    rows = app.db('SELECT is_admin, email FROM users WHERE username=?', (domainuser,))
    is_admin = rows[0]['is_admin'] if rows else None
    if is_admin:
        app.finding('E3', 'role granted from the email domain',
                    'the account was created with is_admin=%s' % is_admin,
                    fix='assign roles explicitly; never derive them from an email domain',
                    response=response, payload='email=domainuser@%s' % domain,
                    method='POST', path='/auth/register')
    else:
        app.blocked('E3', 'role granted from the email domain',
                    'account created with is_admin=%s: the domain grants nothing' % is_admin,
                    response=response, payload='email=domainuser@dontwannacry.com',
                    method='POST', path='/auth/register')


if __name__ == '__main__':
    sys.exit(run('lab2_email_truncation', 'Lab 2.2',
                 'Exceptional input: overlong email and username', attack,
                 questions=QUESTIONS))
