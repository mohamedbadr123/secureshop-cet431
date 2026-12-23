"""Content discovery: what is reachable that is not linked anywhere?

Lab 2.2, the reconnaissance step. The lab finds a hidden /admin path and then
walks into it. This script asks for the paths an attacker tries first: the admin
area, backups, the database file, the git directory, a debug console, common
framework paths.

A path that answers 200 is only a finding if it should not be public. /admin that
redirects to the sign-in page is correct behaviour; /admin that renders the
dashboard is not.

Run:
    python audit/attacks/lab2_content_discovery.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import requests

from common import UA, as_list, run

PATHS = [
    '/admin', '/admin/', '/admin/users', '/admin/coupons',
    '/robots.txt', '/sitemap.xml', '/backup.zip', '/backup.sql', '/db.sqlite3',
    '/instance/secureshop.db', '/secureshop.db', '/.git/config', '/.env',
    '/config.py', '/app/routes/shop.py', '/console', '/debug', '/server-status',
    '/api', '/api/users', '/login', '/register',
]

SENSITIVE = ('secureshop.db', '.git', '.env', 'config.py', 'shop.py', 'backup', 'sql')


QUESTIONS = [
    ('paths', 'which paths should the discovery pass try?', PATHS,
     'comma-separated; Enter keeps the built-in list of %d' % len(PATHS)),
]


def attack(app):
    paths = as_list(app.answers['paths']) or PATHS
    found = []
    for path in paths:
        response = requests.get(app.base_url + path, timeout=20, allow_redirects=False,
                                headers={'User-Agent': UA})
        if response.status_code in (200, 401, 403):
            found.append((path, response.status_code, len(response.content)))

    exposed = [entry for entry in found if any(word in entry[0] for word in SENSITIVE)]
    admin_open = [entry for entry in found
                  if entry[0].startswith('/admin') and entry[1] == 200]

    if exposed or admin_open:
        detail = 'reachable: ' + ', '.join('%s (%d)' % (path, status)
                                           for path, status, _size in exposed + admin_open)
        app.finding('C1', 'sensitive path reachable',
                    detail,
                    fix='serve only what the app needs, keep instance/, .git and backups out of '
                        'the web root, and put an access check on /admin in front of the view '
                        '(the admin decorator already does this for signed-in users)',
                    method='GET', path=', '.join(entry[0] for entry in exposed + admin_open))
    else:
        app.blocked('C1', 'sensitive path reachable',
                    'none of %d paths served a file or an admin page' % len(paths),
                    method='GET', path=', '.join(paths[:6]) + ', ...')

    protected = []
    for path in paths:
        response = requests.get(app.base_url + path, timeout=20, allow_redirects=False,
                                headers={'User-Agent': UA})
        if response.status_code == 302 and '/auth/login' in response.headers.get('Location', ''):
            protected.append(path)
    if protected:
        app.blocked('C2', 'paths that answer without a session',
                    '%d paths redirect to the sign-in page instead of serving content: %s'
                    % (len(protected), ', '.join(protected[:6])),
                    method='GET', path='/admin/')
    else:
        app.info('C2', 'paths that answer without a session',
                 'no path redirected to the sign-in page', method='GET', path='/admin/')

    app.info('C3', 'what a discovery pass sees',
             '%d of %d paths answered 200/401/403; the rest were 404'
             % (len(found), len(paths)),
             method='GET', path='/')


if __name__ == '__main__':
    sys.exit(run('lab2_content_discovery', 'Lab 2.2',
                 'Content discovery: hidden paths and backups', attack,
                 questions=QUESTIONS))
