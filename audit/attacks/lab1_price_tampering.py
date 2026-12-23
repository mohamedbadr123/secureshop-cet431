"""Price tampering: does the app believe the price the client sends?

Lab 1, "Excessive trust in client-side controls". The lab edits the price in the
request and the shop charges the edited price. The fix is to recompute the price
on the server from the product row, which is what this project should do.

What this script sends
    1. add to cart with price=0.01, unit_price=0.01 and subtotal=0.01
    2. checkout with total=0.01, discount_amount=239.95 and amount=0.01
    3. a negative quantity on a cart line

Run:
    python audit/attacks/lab1_price_tampering.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import cart_total, run

QUESTIONS = [
    ('product', 'which product id should the attacker add to the cart?', '5',
     'the shop lists its ids at /product/<id>; 5 is the Coffee Makers'),
    ('quantity', 'how many units?', '4',
     'the test account starts with $1,000 of credit, so keep the total under that'),
    ('price', 'what unit price should the request claim?', '0.01',
     'the number the attacker writes into the form'),
    ('total', 'what order total should the checkout claim?', '0.01', ''),
    ('negative_product', 'which product id for the negative-quantity test?', '3', ''),
    ('negative_quantity', 'what quantity should that test send?', '-5',
     'a negative number is the attack: it would credit the buyer if it worked'),
]


def attack(app):
    answers = app.answers
    product = int(answers['product'])
    quantity = int(answers['quantity'])
    claimed_price = answers['price']
    claimed_total = answers['total']
    negative_product = int(answers['negative_product'])
    negative_quantity = answers['negative_quantity']

    row = app.db('SELECT name, price FROM products WHERE id=?', (product,))
    if not row:
        raise SystemExit('There is no product with id %d in %s.\n'
                         'Start the app once so the sample catalogue is seeded, or pick '
                         'another id.' % (product, app.db_path))
    expected = round(row[0]['price'] * quantity, 2)
    claimed_discount = round(max(expected - float(claimed_total), 0), 2)
    print('product %d is %r at $%.2f, so %d of it should cost $%.2f\n'
          % (product, row[0]['name'], row[0]['price'], quantity, expected))

    buyer = app.client()
    alice = app.account(buyer, 'alice')

    # 1. the price comes along with the add-to-cart request
    buyer.post('/cart/add/%d' % product, {'quantity': str(quantity),
                                          'price': claimed_price,
                                          'unit_price': claimed_price,
                                          'subtotal': claimed_price})
    cart = buyer.get('/cart')
    shown = cart_total(cart.text)
    if shown is not None and abs(shown - expected) < 0.01:
        app.blocked('P1', 'price sent with add-to-cart',
                    'cart still totals $%.2f: the server prices the item itself' % (shown or 0),
                    response=cart,
                    payload='quantity=%d&price=%s&subtotal=%s'
                            % (quantity, claimed_price, claimed_price),
                    method='POST', path='/cart/add/%d' % product)
    else:
        app.finding('P1', 'price sent with add-to-cart',
                    'cart totals %s after sending price=%s' % (shown, claimed_price),
                    fix='read the price from the products table at checkout and ignore any '
                        'price in the request (app/routes/shop.py:_place_order already does this)',
                    response=cart, payload='quantity=%d&price=%s' % (quantity, claimed_price),
                    method='POST', path='/cart/add/%d' % product)

    # 2. the total comes along with the order
    checkout = buyer.post('/checkout', {'total': claimed_total,
                                        'discount_amount': '%.2f' % claimed_discount,
                                        'amount': claimed_total})
    orders = app.db('SELECT o.total_amount FROM orders o JOIN users u ON u.id=o.user_id '
                    'WHERE u.username=? ORDER BY o.id DESC LIMIT 1', (alice,))
    charged = orders[0]['total_amount'] if orders else None
    if charged is not None and abs(charged - expected) < 0.01:
        app.blocked('P2', 'total sent with checkout',
                    'charged $%.2f, the amount the server computed' % charged,
                    response=checkout,
                    payload='total=%s&discount_amount=%.2f' % (claimed_total, claimed_discount),
                    method='POST', path='/checkout')
    else:
        app.finding('P2', 'total sent with checkout',
                    'charged %s after sending total=%s' % (charged, claimed_total),
                    fix='recompute the total inside the checkout transaction and never read '
                        'a total, discount or amount from the form',
                    response=checkout, payload='total=%s' % claimed_total, method='POST',
                    path='/checkout')

    # 3. a negative quantity
    buyer.post('/cart/add/%d' % negative_product, {'quantity': '1'})
    line = app.db("SELECT ci.id FROM cart_items ci JOIN users u ON u.id=ci.user_id "
                  "WHERE u.username=? ORDER BY ci.id DESC", (alice,))
    negative = (buyer.post('/cart/update/%d' % line[0]['id'],
                           {'quantity': negative_quantity}) if line else None)
    rows_left = app.db("SELECT COUNT(*) AS n FROM cart_items ci JOIN users u ON u.id=ci.user_id "
                       "WHERE u.username=?", (alice,))[0]['n']
    app.blocked('P3', 'negative quantity on a cart line',
                'the line was removed instead of creating a negative subtotal (rows left: %d)'
                % rows_left, response=negative, payload='quantity=%s' % negative_quantity,
                method='POST', path='/cart/update/<id>')


if __name__ == '__main__':
    sys.exit(run('lab1_price_tampering', 'Lab 1',
                 'Price tampering: the client sends the price', attack,
                 questions=QUESTIONS))
