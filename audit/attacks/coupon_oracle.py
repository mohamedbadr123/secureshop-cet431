"""Coupon oracle: does the coupon form say which codes exist?

Report 1, A5. Two rejections that should be indistinguishable are compared: a
code that does not exist, and a code that exists but was never issued to this
account. If the answers differ, the form tells an attacker which codes are real,
and with no limit on attempts that turns into a dictionary job.

What this script does
    - registers an account, which is issued SIGNUP30, and puts goods in the cart
    - creates a private promo code the account does not hold, so there is
      something real to find (it is removed again at the end)
    - asks the coupon form for one code of each kind and compares the answers

Run:
    python audit/attacks/coupon_oracle.py
"""

import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import messages, run

QUESTIONS = [
    ('product', 'which product id should the cart hold?', '6',
     '6 is the Backpack; any product with stock works'),
    ('missing_code', 'which code should stand for a code that does not exist?', 'ZZZZZZ', ''),
    ('private_code', 'which private code should exist but not be issued to the account?', 'VIP50',
     'the script creates it in the coupon table and deletes it again at the end'),
    ('held_code', 'which code does the account actually hold?', 'SIGNUP30',
     'the control: this one must be accepted'),
]


def attack(app):
    answers = app.answers
    product = int(answers['product'])
    missing = answers['missing_code'].strip().upper()
    private = answers['private_code'].strip().upper()
    held = answers['held_code'].strip().upper()

    # a private code the attacker does not hold, so there is a real code to find
    connection = sqlite3.connect(app.db_path)
    connection.execute('INSERT OR IGNORE INTO coupons (code, discount_percent, is_active, '
                       'is_one_time_per_user, is_public, used_count) '
                       'VALUES (?, 50, 1, 1, 0, 0)', (private,))
    connection.commit()
    connection.close()
    app.note_cleanup('DELETE FROM coupons WHERE code=?', (private,))

    buyer = app.client()
    name = app.account(buyer, 'oracleuser')
    buyer.post('/cart/add/%d' % product, {'quantity': '1'})

    probes = []
    for code, meaning in ((missing, 'a code that does not exist'),
                          (private, 'a code that exists but was never issued to this account'),
                          (held, 'a code this account holds')):
        response = buyer.post('/checkout', {'coupon_code': code})
        probes.append({'code': code, 'meaning': meaning, 'status': response.status_code,
                       'messages': messages(response.text)})
        print('  %-10s %-55s -> %r'
              % (code, meaning, ' | '.join(probes[-1]['messages']) or '(applied)'))
    print('')

    first, second, control = probes
    distinct = len({tuple(sorted(item['messages'])) for item in (first, second)})
    if distinct > 1:
        app.finding('O1', 'the form tells a real code from a missing one',
                    'a missing code answered %r, a code that exists but was not issued answered '
                    '%r' % (' | '.join(first['messages']) or '(applied)',
                            ' | '.join(second['messages']) or '(applied)'),
                    fix='answer one sentence for every rejection, whatever the reason, and keep '
                        'the reason out of the page',
                    payload='coupon_code=%s then %s' % (missing, private), method='POST',
                    path='/checkout')
    else:
        app.blocked('O1', 'the form tells a real code from a missing one',
                    'both rejections answered the same thing: %r'
                    % (' | '.join(first['messages']) or '(applied)'),
                    payload='coupon_code=%s then %s' % (missing, private), method='POST',
                    path='/checkout')

    if first['status'] == second['status']:
        app.blocked('O2', 'the status code gives nothing away',
                    'both answered HTTP %d' % first['status'],
                    method='POST', path='/checkout')
    else:
        app.finding('O2', 'the status code gives nothing away',
                    'a missing code answered HTTP %d, a real one HTTP %d'
                    % (first['status'], second['status']),
                    fix='answer the same status for every rejection',
                    method='POST', path='/checkout')

    if 'applied' in ' '.join(control['messages']).lower() or control['status'] == 302:
        app.info('O3', 'the control: a code the account holds',
                 'the form accepted %s, so the rejections above are not a broken coupon form'
                 % held, method='POST', path='/checkout')
    else:
        app.info('O3', 'the control: a code the account holds',
                 'answered %r' % (' | '.join(control['messages']) or '(applied)'),
                 method='POST', path='/checkout')


if __name__ == '__main__':
    sys.exit(run('coupon_oracle', 'Report 1, A5',
                 'Coupon oracle: which codes exist', attack, questions=QUESTIONS))
