"""Weak passwords: what will registration accept?

This is finding A8 from my report. Length alone is not a policy: twelve repeated
characters, twelve digits, or a dictionary word with digits on the end are all
twelve characters long.

Run:
    python audit/attacks/weak_passwords.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Throttled, as_list, messages, run

WEAK = [('weakrepeats', 'aaaaaaaaaaaa'), ('weakdigits', '123456789012'),
        ('weakcommon', 'password1234'), ('weakqwerty', 'qwertyuiop12')]
STRONG = ('weakstrong', 'Qm7#kLm2Qz9Rt')

QUESTIONS = [
    ('passwords', 'which weak passwords should it try?',
     [password for _label, password in WEAK],
     'comma-separated; Enter keeps the four the report used'),
    ('strong', 'which strong password should be the control?', STRONG[1],
     'this one must be accepted, or the policy is too strict'),
]


def try_register(app, username, password):
    client = app.client()
    client.get('/auth/register')
    response = client.post('/auth/register', {
        'username': username, 'email': '%s@example.com' % username, 'full_name': username,
        'password': password, 'password2': password}, follow=False)
    if response.status_code == 429 or 'Too many attempts' in response.text:
        raise Throttled('registration answered 429: the per-address registration '
                        'limit is active')
    created = app.db('SELECT COUNT(*) AS n FROM users WHERE username=?', (username,))[0]['n']
    return response, bool(created)


def attack(app):
    answers = app.answers
    given = as_list(answers['passwords'])
    passwords = given or [password for _label, password in WEAK]
    known = dict((password, label) for label, password in WEAK)
    strong = answers['strong']

    accepted = []
    for index, password in enumerate(passwords, start=1):
        label = known.get(password, 'weak%d' % index)
        username = app.unique(label)
        response, created = try_register(app, username, password)
        if created:
            app.track(username)
            accepted.append(password)
        app.check('W-%s' % label, 'password %r' % password,
                  'FINDING' if created else 'BLOCKED',
                  'accepted and created an account' if created
                  else 'refused: %s' % (' | '.join(messages(response.text))[:80]),
                  fix='enforce length, character classes, distinct characters and a dictionary '
                      'check (app/security.py has password_problems)' if created else '',
                  response=response, payload='password=%s' % password, method='POST',
                  path='/auth/register')

    strong_name = app.unique(STRONG[0])
    response, created = try_register(app, strong_name, strong)
    if created:
        app.track(strong_name)
    app.check('W-control', 'the strong control password',
              'BLOCKED' if created else 'FINDING',
              'accepted, as it should be' if created
              else 'a strong password was refused: %s' % ' | '.join(messages(response.text))[:80],
              fix='' if created else 'loosen the policy so a strong password passes',
              response=response, payload='password=%s' % strong, method='POST',
              path='/auth/register')

    if accepted:
        app.finding('W-summary', 'weak passwords accepted',
                    '%d of %d weak passwords created an account: %s'
                    % (len(accepted), len(passwords), ', '.join(accepted)),
                    fix='apply the policy function to every password the user chooses, at '
                        'registration and at change',
                    method='POST', path='/auth/register')
    else:
        app.blocked('W-summary', 'weak passwords accepted',
                    '0 of %d weak passwords was accepted' % len(passwords),
                    method='POST', path='/auth/register')


if __name__ == '__main__':
    sys.exit(run('weak_passwords', 'Report 1, A8', 'Weak passwords at registration', attack,
                 questions=QUESTIONS))
