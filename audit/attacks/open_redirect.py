"""Open redirect: does the login send you to a site the attacker chooses?

The project takes a ?next= parameter after sign-in. If it is not checked, an
attacker can send a link that looks like the shop and lands on their page after
the login. The code is supposed to check the host; this script tries the usual
bypasses.

Run:
    python audit/attacks/open_redirect.py
"""

import os
import sys
from urllib.parse import quote, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Throttled, as_list, run

TARGETS = ['http://evil.example/after', '//evil.example/after', 'https://evil.example',
           '/\\evil.example', '/%09/evil.example', '//evil.example']

QUESTIONS = [
    ('local_next', 'which local next= value should the control use?', '/account/',
     'a local path must still work after the fix'),
    ('targets', 'which off-site next= values should it try?', TARGETS,
     'comma-separated; each one gets a fresh account'),
]

def attack(app):
    answers = app.answers
    local_next = answers['local_next']
    targets = as_list(answers['targets']) or TARGETS

    # the control first: a local next= must still work
    control_user = app.unique('mallory')
    control = app.client()
    control.register(control_user)
    app.track(control_user)
    control.get('/auth/login')
    response = control.post('/auth/login?next=' + quote(local_next),
                            {'username': control_user, 'password': 'Str0ng-Pass-77x'},
                            follow=False)
    if response.status_code == 429:
        raise Throttled('sign-in answered 429: the per-address sign-in limit is active')
    location = response.headers.get('Location', '')
    app.info('O2', 'a local next= value still works',
             'Location: %s' % (location or '(none, HTTP %d)' % response.status_code),
             response=response, method='POST', path='/auth/login?next=' + quote(local_next))

    # then the bypasses, each with a fresh account so the sign-in throttle
    # does not answer for us
    offsite = []
    for index, target in enumerate(targets, start=1):
        username = app.unique('mallory%d' % index)
        client = app.client()
        client.register(username)
        app.track(username)
        client.get('/auth/login')
        response = client.post('/auth/login?next=' + quote(target),
                               {'username': username, 'password': 'Str0ng-Pass-77x'},
                               follow=False)
        if response.status_code == 429:
            raise Throttled('sign-in answered 429: the per-address sign-in limit '
                            'is active')
        location = response.headers.get('Location', '')
        parsed = urlsplit(location)
        elsewhere = (location.startswith('//')
                     or (parsed.scheme in ('http', 'https')
                         and parsed.hostname not in ('127.0.0.1', 'localhost')))
        if elsewhere:
            offsite.append('%s -> %s' % (target, location))

    if offsite:
        app.finding('O1', 'redirect to another host after login',
                    '; '.join(offsite),
                    fix='resolve next against the request host and reject anything whose '
                        'netloc is not this host (app/routes/auth.py does this)',
                    method='POST', path='/auth/login?next=...')
    else:
        app.blocked('O1', 'redirect to another host after login',
                    'all %d next= values were ignored or rewritten to a local path'
                    % len(targets), method='POST', path='/auth/login?next=...')

if __name__ == '__main__':
    sys.exit(run('open_redirect', 'Lab 5', 'Open redirect after sign-in', attack,
                 questions=QUESTIONS))
