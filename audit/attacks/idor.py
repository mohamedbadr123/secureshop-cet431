"""IDOR: reach another customer's order or cart by changing a number.

Lab 5 lists access control bypass; Lab 7 calls the same thing DAC. Order ids in
this project are sequential integers, so the owner check is the only thing
between two accounts.

Run:
    python audit/attacks/idor.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import run

QUESTIONS = [
    ('order_product', "which product id should the victim's order hold?", '8', ''),
    ('cart_product', "which product id should the victim's cart hold?", '7', ''),
    ('quantity', 'how many units in the cart line?', '2', ''),
]


def attack(app):
    answers = app.answers
    order_product = int(answers['order_product'])
    cart_product = int(answers['cart_product'])
    quantity = int(answers['quantity'])

    alice = app.client()
    alice_name = app.account(alice, 'alice')
    alice.post('/cart/add/%d' % order_product, {'quantity': '1'})
    alice.post('/checkout', {})
    order = app.db("SELECT o.id FROM orders o JOIN users u ON u.id=o.user_id "
                   "WHERE u.username=? ORDER BY o.id DESC LIMIT 1", (alice_name,))
    alice.post('/cart/add/%d' % cart_product, {'quantity': str(quantity)})
    cart_row = app.db("SELECT ci.id FROM cart_items ci JOIN users u ON u.id=ci.user_id "
                      "WHERE u.username=? ORDER BY ci.id DESC LIMIT 1", (alice_name,))

    bob = app.client()
    app.account(bob, 'bob')

    # 1. read the order
    if order:
        order_id = order[0]['id']
        response = bob.get('/account/orders/%d' % order_id)
        leaked = ('Access denied' not in response.text
                  and ('Order #%d' % order_id) in response.text)
        if leaked:
            app.finding('I1', "read another customer's order",
                        'order #%d was returned to bob' % order_id,
                        fix='compare the row owner with the session user before rendering it '
                            '(app/routes/account.py does this)',
                        response=response, method='GET',
                        path='/account/orders/%d' % order_id)
        else:
            app.blocked('I1', "read another customer's order",
                        'refused with "Access denied"',
                        response=response, method='GET',
                        path='/account/orders/%d' % order_id)
    else:
        app.info('I1', "read another customer's order", 'alice has no order to read',
                 method='GET', path='/account/orders/1')

    # 2. change the cart row
    if cart_row:
        row_id = cart_row[0]['id']
        response = bob.post('/cart/update/%d' % row_id, {'quantity': '0'})
        left = app.db("SELECT COUNT(*) AS n FROM cart_items ci JOIN users u ON u.id=ci.user_id "
                      "WHERE u.username=?", (alice_name,))[0]['n']
        if left == 0:
            app.finding('I2', "change another customer's cart",
                        'alice cart row %d was deleted by bob' % row_id,
                        fix='check the cart row owner in update and remove '
                            '(app/routes/shop.py does this)',
                        response=response, method='POST',
                        path='/cart/update/%d' % row_id)
        else:
            app.blocked('I2', "change another customer's cart",
                        'refused: alice still has %d cart row(s)' % left,
                        response=response, method='POST',
                        path='/cart/update/%d' % row_id)
    else:
        app.info('I2', "change another customer's cart", 'alice has no cart row',
                 method='POST', path='/cart/update/1')

    # 3. walk a few ids, the way an attacker would
    readable = []
    start = max(1, order[0]['id'] - 2) if order else 1
    for order_id in range(start, start + 5):
        response = bob.get('/account/orders/%d' % order_id, allow_redirects=False)
        if response.status_code == 200 and 'Access denied' not in response.text:
            readable.append(order_id)
    if readable:
        app.finding('I3', 'walk the order ids',
                    'readable ids: %s' % readable,
                    fix='the owner check above, applied to every route that takes an id',
                    method='GET', path='/account/orders/1..5')
    else:
        app.blocked('I3', 'walk the order ids',
                    'ids %d to %d all refused' % (start, start + 4),
                    method='GET', path='/account/orders/1..5')


if __name__ == '__main__':
    sys.exit(run('idor', 'Lab 5 / Lab 7', 'IDOR on orders and cart rows', attack,
                 questions=QUESTIONS))
