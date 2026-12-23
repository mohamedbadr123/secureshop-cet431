"""Odd HTTP methods: OPTIONS, TRACE, PUT, DELETE, PATCH.

Nothing in the course list names this directly, but it is the cheapest thing an
attacker tries after a scan: a method the app forgot to restrict. TRACE echoing
the request is a finding on its own, and so is a PUT or DELETE that changes data.

Run:
    python audit/attacks/http_methods.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import requests

from common import UA, as_list, run

TARGETS = ['/', '/account/', '/admin/', '/cart/add/5', '/account/orders/1']

QUESTIONS = [
    ('targets', 'which paths should PATCH and OPTIONS be sent to?', TARGETS,
     'comma-separated'),
    ('put_path', 'which path should PUT be sent to?', '/cart/add/5',
     'a route that only accepts POST'),
    ('delete_path', 'which path should DELETE be sent to?', '/cart/remove/1', ''),
]

def attack(app):
    answers = app.answers
    targets = as_list(answers['targets'])
    put_path = answers['put_path']
    delete_path = answers['delete_path']

    user = app.client()
    app.account(user, 'laura')
    cookie = user.session.cookies.get_dict()

    def send(method, path, **kwargs):
        return requests.request(method, app.base_url + path, timeout=20,
                                headers={'User-Agent': UA}, cookies=cookie,
                                allow_redirects=False, **kwargs)

    # TRACE must never echo
    trace = send('TRACE', '/')
    echoes = trace.status_code == 200 and 'TRACE' in trace.text
    (app.finding if echoes else app.blocked)(
        'M1', 'TRACE echoes the request',
        'TRACE answered %d and echoed the request' % trace.status_code if echoes
        else 'TRACE answered %d without echoing' % trace.status_code,
        fix='the framework already refuses TRACE; keep it that way at the proxy',
        response=trace, method='TRACE', path='/')

    # PUT and DELETE against routes that only accept POST
    changed = []
    before = app.db('SELECT COUNT(*) AS n FROM cart_items')[0]['n']
    put = send('PUT', put_path, data={'quantity': '1'})
    delete = send('DELETE', delete_path)
    after = app.db('SELECT COUNT(*) AS n FROM cart_items')[0]['n']
    if after != before:
        changed.append('cart rows %d -> %d' % (before, after))
    for method, response in (('PUT', put), ('DELETE', delete)):
        if response.status_code == 200:
            changed.append('%s answered 200' % method)
    (app.finding if changed else app.blocked)(
        'M2', 'PUT and DELETE on a POST-only route',
        ', '.join(changed) if changed else 'both answered %d / %d, nothing changed'
        % (put.status_code, delete.status_code),
        fix='declare methods explicitly on every route (Flask returns 405 for the rest)',
        response=put, method='PUT', path=put_path)

    # PATCH and OPTIONS across the app
    statuses = []
    for path in targets:
        patch = send('PATCH', path)
        options = send('OPTIONS', path)
        statuses.append('%s PATCH %d / OPTIONS %d' % (path, patch.status_code,
                                                      options.status_code))
    app.info('M3', 'PATCH and OPTIONS across the app', '; '.join(statuses),
             method='PATCH', path=', '.join(targets))

if __name__ == '__main__':
    sys.exit(run('http_methods', 'Lab 9', 'Odd HTTP methods', attack,
                 questions=QUESTIONS))
