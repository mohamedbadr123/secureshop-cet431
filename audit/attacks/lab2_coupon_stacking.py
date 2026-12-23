"""Coupon stacking: can two discounts ride on one order, or one coupon be reused?

Lab 2.1, "Flawed enforcement of business rules". The lab applies one coupon, then
another, and the discounts stack. The fix is to remember every code applied, cap
the discount, and keep one redemption row per coupon per account.

What this script does
    - applies SIGNUP30, then WELCOME10, and reads the discount after each
    - places the order and reads the discount that was actually recorded
    - applies SIGNUP30 again after it was used

How it decides. The two codes are looked up in the coupons table, and each one
is priced on its own against the cart subtotal, cap included. Applying the
second code is only stacking if the cart ends up with more discount than the
better of the two codes is worth alone. A 10% code replaced by a 30% code is one
coupon, not two, and the script says so instead of calling it a finding.

Run:
    python audit/attacks/lab2_coupon_stacking.py
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import alerts, run

QUESTIONS = [
    ('first_code', 'which coupon code should the attacker apply first?', 'SIGNUP30',
     'a new account is granted SIGNUP30 at registration and WELCOME10 at first sign-in'),
    ('second_code', 'which second coupon code should go on the same order?', 'WELCOME10', ''),
    ('product', 'which product id should the cart hold?', '3', ''),
    ('quantity', 'how many units?', '2', ''),
]


def discount_on(page):
    match = re.search(r'Discount:\s*[^$]*\$([0-9.]+)', page)
    return float(match.group(1)) if match else 0.0


def coupon_terms(app, code):
    """The percentage and the cap the shop stores for a code, or None."""
    rows = app.db('SELECT code, discount_percent, max_discount_amount FROM coupons '
                  'WHERE code=?', ((code or '').strip().upper(),))
    return rows[0] if rows else None


def worth_alone(terms, subtotal):
    """What one coupon on its own takes off this subtotal, cap included."""
    if not terms:
        return None
    value = round(subtotal * (terms['discount_percent'] / 100.0), 2)
    if terms['max_discount_amount'] is not None:
        value = min(value, terms['max_discount_amount'])
    return value


def explain(code, terms, subtotal):
    """One sentence a marker can check against the coupon table."""
    if not terms:
        return '%s is not a coupon in the shop\'s table' % code
    raw = round(subtotal * (terms['discount_percent'] / 100.0), 2)
    cap = terms['max_discount_amount']
    if cap is not None and raw > cap:
        return ('%s alone is %d%% of $%.2f = $%.2f, capped at $%.2f'
                % (code, terms['discount_percent'], subtotal, raw, cap))
    return ('%s alone is %d%% of $%.2f = $%.2f'
            % (code, terms['discount_percent'], subtotal, raw))


def attack(app):
    answers = app.answers
    first_code = answers['first_code']
    second_code = answers['second_code']
    product = int(answers['product'])
    quantity = int(answers['quantity'])

    client = app.client()
    bob = app.account(client, 'bob')
    client.post('/cart/add/%d' % product, {'quantity': str(quantity)})

    subtotal = round(app.db('SELECT COALESCE(SUM(p.price * ci.quantity), 0) AS s '
                            'FROM cart_items ci JOIN products p ON p.id = ci.product_id '
                            'JOIN users u ON u.id = ci.user_id WHERE u.username=?',
                            (bob,))[0]['s'], 2)
    first_terms = coupon_terms(app, first_code)
    second_terms = coupon_terms(app, second_code)
    first_alone = worth_alone(first_terms, subtotal)
    second_alone = worth_alone(second_terms, subtotal)
    single_max = max([value for value in (first_alone, second_alone)
                      if value is not None] or [0.0])
    print('cart subtotal $%.2f; %s; %s\n'
          % (subtotal, explain(first_code, first_terms, subtotal),
             explain(second_code, second_terms, subtotal)))

    client.post('/checkout', {'coupon_code': first_code})
    first = discount_on(client.get('/checkout').text)
    client.post('/checkout', {'coupon_code': second_code})
    second = discount_on(client.get('/checkout').text)

    # Two codes stack only if the cart ends up with more discount than either
    # code is worth on its own. A second, stronger code replacing a weaker one
    # is one coupon, not two.
    if second > single_max + 0.01:
        app.finding('C1', 'two different coupons stacked',
                    '$%.2f after the first code and $%.2f after the second, while the better '
                    'of the two codes is worth $%.2f alone on this cart: the discounts added up'
                    % (first, second, single_max),
                    fix='keep one code per order and recompute the discount from that single '
                        'code inside the order transaction')
    else:
        app.blocked('C1', 'two different coupons stacked',
                    'one code at a time: $%.2f after %s, then $%.2f after %s. The second is '
                    'worth that much on its own (%s), so the first code was replaced, not added'
                    % (first, first_code, second, second_code,
                       explain(second_code, second_terms, subtotal)))

    order = client.post('/checkout', {})
    recorded = app.db('SELECT o.id, o.total_amount, o.discount_amount, o.coupon_code '
                      'FROM orders o JOIN users u ON u.id=o.user_id '
                      'WHERE u.username=? ORDER BY o.id DESC LIMIT 1', (bob,))
    redemptions = app.db('SELECT COUNT(*) AS n FROM coupon_redemptions cr '
                         'JOIN users u ON u.id=cr.user_id WHERE u.username=?',
                         (bob,))[0]['n']
    row = recorded[0] if recorded else None
    if row is None:
        app.info('C2', 'discount recorded on the order',
                 'no order was created, so there is no discount to read')
    else:
        order_code = (row['coupon_code'] or '').strip().upper()
        order_terms = coupon_terms(app, order_code)
        expected = worth_alone(order_terms, subtotal)
        taken = row['discount_amount'] or 0.0
        if expected is not None and abs(taken - expected) <= 0.01:
            app.blocked('C2', 'discount recorded on the order',
                        'order #%d carries $%.2f of discount and one code, %s: %s'
                        % (row['id'], taken, order_code,
                           explain(order_code, order_terms, subtotal)),
                        response=order)
        elif taken > single_max + 0.01:
            app.finding('C2', 'discount recorded on the order',
                        'order #%d carries $%.2f of discount, more than the best single code '
                        '($%.2f)' % (row['id'], taken, single_max),
                        fix='apply at most one coupon per order and record which one')
        else:
            app.blocked('C2', 'discount recorded on the order',
                        'order #%d carries $%.2f of discount, at most one code (%s)'
                        % (row['id'], taken, order_code or 'none'),
                        response=order)

    client.post('/cart/add/%d' % product, {'quantity': '1'})   # the coupon form needs a cart
    used_code = (row['coupon_code'] if row and row['coupon_code'] else second_code)
    replay = client.post('/checkout', {'coupon_code': used_code})
    page = replay
    if 'already used' in page.text.lower():
        app.blocked('C3', 'reuse a coupon after it was spent',
                    'refused with "You have already used this coupon."',
                    response=replay, payload='coupon_code=%s' % used_code, method='POST',
                    path='/checkout')
    else:
        app.finding('C3', 'reuse a coupon after it was spent',
                    'the coupon was accepted again after the order that used it',
                    fix='insert the redemption row inside the order transaction and rely on a '
                        'unique (user_id, coupon_id) constraint',
                    response=replay, payload='coupon_code=%s' % used_code, method='POST',
                    path='/checkout')
    if redemptions > 1:
        app.finding('C4', 'redemption rows for one coupon',
                    '%d redemption rows exist after one order' % redemptions,
                    fix='unique constraint on coupon_redemptions(user_id, coupon_id)')
    else:
        app.blocked('C4', 'redemption rows for one coupon',
                    '%d redemption row for one order' % redemptions)


if __name__ == '__main__':
    sys.exit(run('lab2_coupon_stacking', 'Lab 2.1',
                 'Coupon stacking and reuse', attack, questions=QUESTIONS))
