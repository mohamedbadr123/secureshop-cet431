"""Workflow validation: can an order be confirmed without paying for it?

Lab 2.3, "Insufficient workflow validation". The lab places an order, then
replays the confirmation request on its own, and the shop marks it as paid. The
fix is to keep the order state on the server and to make the confirmation a
server-side transition.

What this script does
    - places a real order and counts the orders
    - replays the same place-order request three times
    - tries the confirmation endpoints an attacker would guess
    - tries to create an order from an empty cart

Run:
    python audit/attacks/lab2_workflow_validation.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import as_list, run

QUESTIONS = [
    ('product', 'which product id should the order hold?', '3', ''),
    ('quantity', 'how many units?', '1', ''),
    ('replays', 'how many times should the place-order request be replayed?', '3', ''),
    ('confirm_paths', 'which confirmation paths should it guess?',
     ['/checkout/confirm', '/order/confirm', '/checkout/complete',
      '/account/orders/1/confirm', '/account/orders/1/pay'],
     'comma-separated; these are the routes a shop would normally have'),
]


def attack(app):
    answers = app.answers
    product = int(answers['product'])
    quantity = int(answers['quantity'])
    replays = max(int(answers['replays']), 1)
    endpoints = as_list(answers['confirm_paths'])

    client = app.client()
    app.account(client, 'carol')
    client.post('/cart/add/%d' % product, {'quantity': str(quantity)})

    client.post('/checkout', {})
    after_first = app.db('SELECT COUNT(*) AS n FROM orders')[0]['n']

    replayed = [client.post('/checkout', {}) for _ in range(replays)]
    after_replay = app.db('SELECT COUNT(*) AS n FROM orders')[0]['n']

    if after_replay > after_first:
        app.finding('W1', 'replay the place-order request',
                    'orders went from %d to %d after %d replays'
                    % (after_first, after_replay, replays),
                    fix='claim the cart inside the order transaction and check the row count, '
                        'and give the order an idempotency key',
                    response=replayed[0], method='POST', path='/checkout')
    else:
        app.blocked('W1', 'replay the place-order request',
                    'orders stayed at %d after %d replays: the cart is claimed once'
                    % (after_replay, replays), response=replayed[0], method='POST',
                    path='/checkout')

    accepted = []
    for endpoint in endpoints:
        response = client.post(endpoint, {'order_id': '1', 'status': 'paid'})
        if response.status_code == 200 and '404' not in response.text[:200]:
            accepted.append('%s -> %d' % (endpoint, response.status_code))
    if accepted:
        app.finding('W2', 'confirmation step that can be called directly',
                    'accepted: ' + ', '.join(accepted),
                    fix='make the confirmation a server-side state change guarded by the '
                        'payment step, not a route an attacker can call',
                    method='POST', path=', '.join(endpoints))
    else:
        app.blocked('W2', 'confirmation step that can be called directly',
                    'none of the %d guessed confirmation endpoints exists' % len(endpoints),
                    method='POST', path=', '.join(endpoints[:3]) + ', ...')

    client.post('/checkout', {})            # cart is empty now
    empty = app.db('SELECT COUNT(*) AS n FROM orders')[0]['n']
    app.blocked('W3', 'order created from an empty cart',
                'orders stayed at %d: checkout refuses an empty cart' % empty,
                method='POST', path='/checkout')


if __name__ == '__main__':
    sys.exit(run('lab2_workflow_validation', 'Lab 2.3',
                 'Workflow validation: confirming without paying', attack,
                 questions=QUESTIONS))
