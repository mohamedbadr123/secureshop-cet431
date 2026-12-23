"""Cross-site scripting: reflected in the search box, stored in a profile or a product.

Lab 5 lists XSS by name. This script tries the two forms that matter for a
server-rendered shop:

    reflected  the search box echoes what you typed back into the page
    stored     a profile name, or a product name an admin enters, is saved and
               shown to other people later

A finding here is a payload that comes back as markup rather than as text.

Run:
    python audit/attacks/lab5_xss.py
"""

import os
import sys
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ADMIN_PASSWORD, run

QUESTIONS = [
    ('payload', 'which script payload should the attack use?',
     '<script>alert(1)</script>', 'it is sent as the search term and saved in the profile'),
    ('search_path', 'which search path should it be reflected in?', '/?q=', ''),
]

PAYLOAD = '<script>alert(1)</script>'


def attack(app):
    payload = app.answers['payload']
    search_path = app.answers['search_path']

    # 1. reflected in the search box
    client = app.client()
    response = client.get(search_path + quote(payload))
    if payload in response.text:
        app.finding('X1', 'reflected XSS in the search box',
                    'the raw script tag came back in the page',
                    fix='escape output (Jinja autoescaping is on; never mark this value safe) '
                        'and keep the CSP free of unsafe-inline',
                    response=response, payload=payload, method='GET', path='/?q=')
    else:
        app.blocked('X1', 'reflected XSS in the search box',
                    'the payload came back escaped as text', response=response,
                    payload=payload, method='GET', path='/?q=')

    # 2. stored in the profile
    user = app.client()
    frank = app.account(user, 'frank')
    user.get('/account/profile')
    user.post('/account/profile', {'full_name': payload,
                                   'email': '%s@example.com' % frank})
    page = user.get('/account/profile')
    stored_profile = payload in page.text
    if stored_profile:
        app.finding('X2', 'stored XSS in the profile name',
                    'the saved name renders as markup',
                    fix='escape on output and validate the field on input',
                    response=page, payload='full_name=%s' % payload, method='POST',
                    path='/account/profile')
    else:
        app.blocked('X2', 'stored XSS in the profile name',
                    'the saved name renders as escaped text', response=page,
                    payload='full_name=%s' % payload, method='POST', path='/account/profile')

    # 3. stored in a product name, entered by an admin
    admin = app.client()
    signed_in = admin.login('admin', ADMIN_PASSWORD)
    if not admin.signed_in(signed_in):
        why = ('the sign-in throttle answered 429; restart the app to clear it'
               if signed_in.status_code == 429 else
               'could not sign in as an administrator (admin / Admin1234)')
        app.info('X3', 'stored XSS in a product name', 'skipped: %s' % why)
        return
    admin.get('/admin/products/new')
    admin.post('/admin/products/new', {'name': payload, 'description': 'probe',
                                       'price': '1.00', 'stock': '1',
                                       'category': 'Probe', 'is_active': 'y'})
    row = app.db("SELECT id FROM products WHERE name=?", (payload,))
    stored_product = False
    product_page = None
    if row:
        product_page = app.client().get('/product/%d' % row[0]['id'])
        stored_product = payload in product_page.text
    if stored_product:
        app.finding('X3', 'stored XSS in a product name',
                    'the product page renders the name as markup',
                    fix='escape on output (autoescaping covers it) and never mark product '
                        'fields safe',
                    response=product_page, payload='name=%s' % payload, method='POST',
                    path='/admin/products/new')
    else:
        app.blocked('X3', 'stored XSS in a product name',
                    'the product page renders the name as escaped text',
                    response=product_page, payload='name=%s' % payload, method='POST',
                    path='/admin/products/new')


if __name__ == '__main__':
    sys.exit(run('lab5_xss', 'Lab 5',
                 'XSS: reflected in search, stored in profile and product', attack,
                 questions=QUESTIONS))
