"""Privilege escalation: from a normal account to the admin area.

Lab 5 lists privilege escalation and access-control bypass by name; Lab 7 is the
authorization lab. This script tries the routes and the field-level tricks a
normal customer would use to become an administrator.

Run:
    python audit/attacks/lab5_privilege_escalation.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import as_list, run

QUESTIONS = [
    ('admin_paths', 'which admin pages should the normal user try to open?',
     ['/admin/', '/admin/users', '/admin/products', '/admin/coupons'], 'comma-separated'),
    ('product', 'which product id should the normal user try to delete?', '1', ''),
    ('extra_credit', 'what store credit should the profile form try to set?', '999999',
     'sent as store_credit on the profile update, with is_admin=y'),
]


def attack(app):
    answers = app.answers
    admin_paths = as_list(answers['admin_paths'])
    product = int(answers['product'])
    extra_credit = answers['extra_credit']

    user = app.client()
    grace = app.account(user, 'grace')

    # 1. the admin pages, as a normal user
    opened = []
    for path in admin_paths:
        response = user.get(path, allow_redirects=False)
        if response.status_code == 200:
            opened.append(path)
    if opened:
        app.finding('U1', 'admin pages open to a normal user',
                    'opened: ' + ', '.join(opened),
                    fix='put the admin decorator on every admin route and check is_admin '
                        'server-side (app/routes/admin.py does this)',
                    method='GET', path=', '.join(opened))
    else:
        app.blocked('U1', 'admin pages open to a normal user',
                    'all four admin routes answered 403', method='GET', path='/admin/')

    # 2. an admin action, as a normal user
    response = user.post('/admin/products/%d/delete' % product)
    row = app.db('SELECT is_active FROM products WHERE id=?', (product,))
    still_active = row[0]['is_active'] if row else None
    if response.status_code == 200 and not still_active:
        app.finding('U2', 'admin action callable by a normal user',
                    'the product was deactivated',
                    fix='same decorator on the action routes, not only on the pages',
                    response=response, method='POST',
                    path='/admin/products/%d/delete' % product)
    else:
        app.blocked('U2', 'admin action callable by a normal user',
                    'HTTP %d, product still active=%s' % (response.status_code, still_active),
                    response=response, method='POST',
                    path='/admin/products/%d/delete' % product)

    # 3. mass assignment: send is_admin with the profile update
    user.get('/account/profile')
    user.post('/account/profile', {'full_name': 'Grace',
                                   'email': '%s@example.com' % grace,
                                   'is_admin': 'y', 'store_credit': extra_credit})
    row = app.db('SELECT is_admin, store_credit FROM users WHERE username=?', (grace,))[0]
    if row['is_admin'] or row['store_credit'] > 1000:
        app.finding('U3', 'mass assignment on the profile form',
                    'is_admin=%s, store_credit=%s after the update'
                    % (row['is_admin'], row['store_credit']),
                    fix='bind only the fields the form declares; never pass request data '
                        'straight onto the model',
                    method='POST', path='/account/profile')
    else:
        app.blocked('U3', 'mass assignment on the profile form',
                    'is_admin=%s and credit unchanged at %s: the extra fields are ignored'
                    % (row['is_admin'], row['store_credit']),
                    method='POST', path='/account/profile')

    # 4. the last-admin rule (RBAC, self-approval)
    admin = app.client()
    signed_in = admin.login('admin', 'Admin1234')
    admin_row = app.db("SELECT id FROM users WHERE username='admin'")
    if not admin.signed_in(signed_in) or not admin_row:
        why = ('the sign-in throttle answered 429; restart the app to clear it'
               if signed_in.status_code == 429 else
               'no working administrator sign-in (admin / Admin1234) on this instance')
        app.info('U4', 'admin demotes themselves', 'skipped: %s' % why)
        return
    admin_id = admin_row[0]['id']
    admin.post('/admin/users/%d/toggle-admin' % admin_id)
    still = app.db("SELECT is_admin FROM users WHERE username='admin'")[0]['is_admin']
    if still:
        app.blocked('U4', 'admin demotes themselves',
                    'refused: the only administrator keeps the role', method='POST',
                    path='/admin/users/<id>/toggle-admin')
    else:
        app.finding('U4', 'admin demotes themselves',
                    'the last administrator was demoted',
                    fix='refuse to remove the last admin (app/routes/admin.py does this)',
                    method='POST', path='/admin/users/<id>/toggle-admin')


if __name__ == '__main__':
    sys.exit(run('lab5_privilege_escalation', 'Lab 5 / Lab 7',
                 'Privilege escalation: normal user to /admin', attack,
                 questions=QUESTIONS))
