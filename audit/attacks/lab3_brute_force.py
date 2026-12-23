"""Brute force: how many guesses will the sign-in form answer?

Lab 3.1, "Brute force of the 2FA code". The lab walks 0000 to 9999 against the
code check. This project has no 2FA, so the script does the equivalent against
the step that does exist, the sign-in form, and also asks whether any 2FA or
verification endpoint exists at all.

The number that matters is how many attempts are answered before the server
stops: with a 4-digit code and no limit, 10,000 requests is a few minutes.

Run:
    python audit/attacks/lab3_brute_force.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import requests

from common import UA, as_list, run

QUESTIONS = [
    ('username', 'which username should the brute force attack?', '',
     'leave it empty for a fresh throwaway account, or type an account that exists'),
    ('attempts', 'how many wrong passwords should it try?', '12', ''),
    ('twofa_paths', 'which two-factor paths should it look for?',
     ['/auth/2fa', '/auth/verify', '/verify', '/auth/code', '/mfa'], 'comma-separated'),
]


def attack(app):
    answers = app.answers
    chosen = answers['username'].strip()
    attempts = max(int(answers['attempts']), 1)
    endpoints = as_list(answers['twofa_paths'])

    target = app.client()
    victim = chosen or app.account(target, 'victim')
    if chosen:
        print('attacking the existing account %r\n' % chosen)

    attacker = app.client()
    attacker.get('/auth/login')
    statuses = []
    for _ in range(attempts):
        response = attacker.post('/auth/login', {'username': victim, 'password': '0000'},
                                 follow=False)
        statuses.append(response.status_code)
        if response.status_code == 429:
            break

    if 429 in statuses:
        app.blocked('B1', 'brute force the sign-in form',
                    'answered %d attempts, then 429 for the rest'
                    % statuses.index(429),
                    method='POST', path='/auth/login')
    else:
        app.finding('B1', 'brute force the sign-in form',
                    '%d wrong passwords were all answered with no throttle' % len(statuses),
                    fix='add a per-address and per-account limit with a 429 after a handful of '
                        'failures (app/security.py already has one; keep it applied here)',
                    method='POST', path='/auth/login')

    # is there a second factor to brute force at all?
    existing = []
    for endpoint in endpoints:
        response = requests.get(app.base_url + endpoint, timeout=20,
                                headers={'User-Agent': UA})
        if response.status_code != 404:
            existing.append('%s -> %d' % (endpoint, response.status_code))
    if existing:
        app.finding('B2', 'a 2FA endpoint to brute force',
                    'found: ' + ', '.join(existing),
                    fix='rate limit the code check and expire the code after a few attempts',
                    method='GET', path=', '.join(endpoints))
    else:
        app.blocked('B2', 'a 2FA endpoint to brute force',
                    'no 2FA endpoint exists, so there is no code to walk from 0000 to 9999',
                    method='GET', path=', '.join(endpoints))

    # and the right password after the loop
    correct = attacker.post('/auth/login', {'username': victim,
                                            'password': 'Str0ng-Pass-77x'}, follow=False)
    if correct.status_code == 429:
        app.blocked('B3', 'the correct password after the loop',
                    'still 429: the block covers the right password too',
                    response=correct, method='POST', path='/auth/login')
    else:
        app.finding('B3', 'the correct password after the loop',
                    'HTTP %d: the account was still open to a guess after the loop'
                    % correct.status_code,
                    fix='keep the block for the whole window, including for the right password',
                    response=correct, method='POST', path='/auth/login')


if __name__ == '__main__':
    sys.exit(run('lab3_brute_force', 'Lab 3.1',
                 'Brute force on sign-in and the 2FA code', attack, questions=QUESTIONS))
