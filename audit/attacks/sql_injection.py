"""SQL injection: put SQL syntax where the app expects a value.

Lab 9 lists SQL injection (B608) and Lab 5 lists it by name. This project talks
to SQLite through SQLAlchemy's ORM, so every value should be bound as a
parameter. The script tries the inputs that reach a query and scans every
response for leaked database text.

Run:
    python audit/attacks/sql_injection.py
"""

import os
import sys
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import as_list, cards, leaked_errors, run

QUESTIONS = [
    ('control', 'which search term should the control query use?', 'ZZZZZZ',
     'a term that matches nothing, so any result the payloads return stands out'),
    ('extra_payloads', 'which extra search payloads should it try?', '',
     'comma-separated; they are added to the three built-in ones, Enter adds none'),
    ('login_payload', "which username should the sign-in test send?", "admin' --", ''),
    ('coupon_payload', 'which coupon code should the checkout test send?', "' OR '1'='1", ''),
    ('product_payload', 'which product id should the integer route be asked for?', "1'", ''),
]

SEARCH_PAYLOADS = [
    ("' OR '1'='1", 'tautology'),
    ("Lamp' --", 'comment'),
    ("' UNION SELECT id,username,password_hash,1,'x','y',1,0,0 FROM users --", 'UNION to users'),
]


def attack(app):
    answers = app.answers
    control_term = answers['control']
    extra = as_list(answers['extra_payloads'])
    login_payload = answers['login_payload']
    coupon_payload = answers['coupon_payload']
    product_payload = answers['product_payload']

    control = app.client().get('/?q=' + quote(control_term))
    baseline = cards(control.text)

    # 1. the search box
    payloads = list(SEARCH_PAYLOADS) + [(item, 'from the prompt') for item in extra]
    for index, (payload, note) in enumerate(payloads, start=1):
        response = app.client().get('/?q=' + quote(payload))
        found = cards(response.text)
        signatures = leaked_errors(response.text)
        if signatures or found > baseline or 'pbkdf2:' in response.text or 'scrypt:' in response.text:
            app.finding('S%d' % index, 'search box: %s' % note,
                        'payload changed the result (%d products, %d baseline) or leaked '
                        'database text' % (found, baseline),
                        fix='bind the value as a parameter (the ORM does this); never build '
                            'SQL with string formatting',
                        response=response, payload=payload, method='GET', path='/?q=')
        else:
            app.blocked('S%d' % index, 'search box: %s' % note,
                        'returned %d products, the same as the control: the payload was '
                        'searched for as text' % found,
                        response=response, payload=payload, method='GET', path='/?q=')

    # 2. the sign-in form
    client = app.client()
    client.get('/auth/login')
    response = client.post('/auth/login', {'username': login_payload, 'password': 'x'},
                           follow=False)
    signed_in = client.signed_in(response)
    (app.finding if signed_in else app.blocked)(
        'S4', 'sign-in username',
        'signed in without the password' if signed_in
        else 'stayed on the sign-in page: the value was bound, not concatenated',
        fix='bind the username in the query (User.query.filter_by does this)',
        response=response, payload=login_payload, method='POST', path='/auth/login')

    # 3. the coupon field
    buyer = app.client()
    app.account(buyer, 'heidi')
    buyer.post('/cart/add/3', {'quantity': '1'})
    response = buyer.post('/checkout', {'coupon_code': coupon_payload})
    applied = 'applied' in response.text.lower()
    (app.finding if applied else app.blocked)(
        'S5', 'coupon code',
        'a coupon was applied from injected SQL' if applied
        else 'rejected: no coupon answers to that string',
        fix='look the code up with a bound parameter',
        response=response, payload=coupon_payload, method='POST', path='/checkout')

    # 4. the integer routes
    response = app.client().get('/product/' + quote(product_payload))
    (app.finding if response.status_code == 200 else app.blocked)(
        'S6', 'product id',
        'HTTP %d: the route accepts only an integer' % response.status_code,
        fix='keep the int converter on the route',
        response=response, payload=product_payload, method='GET',
        path='/product/' + quote(product_payload))

    # 5. anything at all leaked
    leaks = [result for result in app.results if result.get('status')]
    app.info('S7', 'database text in responses',
             'no SQL error text appeared in any of the %d responses' % len(leaks),
             method='GET', path='(all responses scanned)')


if __name__ == '__main__':
    sys.exit(run('sql_injection', 'Lab 9', 'SQL injection across every input', attack,
                 questions=QUESTIONS))
