"""Build a 'Phase 1 baseline' copy: current code with the Phase 2 control for
one finding removed. Used only to confirm each finding reproduces; every
reversion is printed as a diff so the reports can quote it.

Usage: python3 make_vuln.py SRC_DIR DST_DIR
"""
import os
import shutil
import sys

SRC, DST = sys.argv[1], sys.argv[2]
if os.path.exists(DST):
    shutil.rmtree(DST)
shutil.copytree(SRC, DST, ignore=shutil.ignore_patterns('instance', '__pycache__', '*.db'))

patches = []


def patch(relpath, old, new, label):
    path = os.path.join(DST, relpath)
    with open(path, encoding='utf-8') as fh:
        text = fh.read()
    if old not in text:
        raise SystemExit('PATCH FAILED (%s): anchor not found in %s' % (label, relpath))
    text = text.replace(old, new, 1)
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write(text)
    patches.append((label, relpath, old, new))


# ---------------------------------------------------------------- finding 1
PLACE_ORDER_OLD_START = 'def _place_order(lines, subtotal, applied_coupon, discount, total):'
PLACE_ORDER_END = "@bp.route('/checkout/remove-coupon'"

shop_path = os.path.join(DST, 'app/routes/shop.py')
shop_text = open(shop_path, encoding='utf-8').read()
start = shop_text.index(PLACE_ORDER_OLD_START)
end = shop_text.index(PLACE_ORDER_END)
old_block = shop_text[start:end]

NEW_PLACE_ORDER = '''def _place_order(lines, subtotal, applied_coupon, discount, total):
    """Phase 1 baseline: read the balance and the stock, then write them back.

    This is the pre-hardening logic. Every value below is read into Python,
    decided on, and written afterwards, so two requests that overlap both act
    on the same stale snapshot.
    """
    user = db.session.get(User, current_user.id)
    if user.store_credit < total:
        flash('Insufficient store credit.', 'danger')
        return redirect(url_for('shop.checkout'))

    user.store_credit = round(user.store_credit - total, 2)

    for line in lines:
        product = db.session.get(Product, line['product_id'])
        product.stock = product.stock - line['quantity']

    db.session.execute(
        delete(CartItem)
        .where(CartItem.user_id == current_user.id)
        .execution_options(synchronize_session=False)
    )

    order = Order(
        user_id=current_user.id,
        total_amount=total,
        discount_amount=discount,
        coupon_code=applied_coupon.code if applied_coupon else None,
        status='Completed'
    )
    db.session.add(order)
    db.session.flush()

    for line in lines:
        db.session.add(OrderItem(
            order_id=order.id,
            product_id=line['product_id'],
            quantity=line['quantity'],
            price_at_purchase=line['price']
        ))

    if applied_coupon:
        db.session.add(CouponRedemption(
            user_id=current_user.id,
            coupon_id=applied_coupon.id,
            order_id=order.id
        ))
        applied_coupon.used_count = (applied_coupon.used_count or 0) + 1

    db.session.commit()

    session.pop('coupon_code', None)
    flash(f'Order #{order.id} placed successfully! Total: ${total:.2f}', 'success')
    return redirect(url_for('account.orders'))


'''
shop_text = shop_text[:start] + NEW_PLACE_ORDER + shop_text[end:]
open(shop_path, 'w', encoding='utf-8').write(shop_text)
patches.append(('Finding 1: checkout race', 'app/routes/shop.py', old_block, NEW_PLACE_ORDER))

# ---------------------------------------------------------------- finding 7
patch('app/routes/shop.py',
      """            coupon = Coupon.query.filter_by(code=code, is_active=True).first()
            if coupon is None or not user_may_use_coupon(current_user, coupon):
                flash(_coupon_rejection_message(), 'danger')
            elif coupon.is_one_time_per_user and coupon_used_by(current_user, coupon):
                flash('You have already used this coupon.', 'danger')
            elif coupon.max_total_uses is not None and coupon.used_count >= coupon.max_total_uses:
                flash(_coupon_rejection_message(), 'danger')
            elif coupon.discount_percent < 1 or coupon.discount_percent > 50:
                flash(_coupon_rejection_message(), 'danger')""",
      """            coupon = Coupon.query.filter_by(code=code, is_active=True).first()
            if coupon is None:
                flash('Coupon code not found.', 'danger')
            elif not user_may_use_coupon(current_user, coupon):
                flash('That coupon is not available for your account.', 'danger')
            elif coupon.is_one_time_per_user and coupon_used_by(current_user, coupon):
                flash('You have already used this coupon.', 'danger')
            elif coupon.max_total_uses is not None and coupon.used_count >= coupon.max_total_uses:
                flash('This coupon has reached its usage limit.', 'danger')
            elif coupon.discount_percent < 1 or coupon.discount_percent > 50:
                flash('Coupon is misconfigured.', 'danger')""",
      'Finding 7: coupon form oracle')

# ---------------------------------------------------------------- finding 4
patch('app/security.py',
      """def limit(bucket, limit_per_window, window_seconds, key=None):
    \"\"\"Return True when the request is allowed.\"\"\"
    return limiter.hit(bucket, key or client_ip(), limit_per_window, window_seconds)""",
      """def limit(bucket, limit_per_window, window_seconds, key=None):
    \"\"\"Phase 1 baseline: no throttling is applied anywhere.\"\"\"
    return True""",
      'Finding 4: no rate limiting')

# ---------------------------------------------------------------- finding 5
sec_path = os.path.join(DST, 'app/security.py')
sec_text = open(sec_path, encoding='utf-8').read()
p5_start = sec_text.index('def password_problems(')
p5_end = sec_text.index('# --------------------------------------------------------------------------\n# Coupons issued to an account')
old_p5 = sec_text[p5_start:p5_end]
NEW_P5 = '''def password_problems(password, username=None, email=None):
    """Phase 1 baseline: the only password rule is the 12-character minimum
    enforced by the form's Length validator. Composition is not checked."""
    return []


'''
sec_text = sec_text[:p5_start] + NEW_P5 + sec_text[p5_end:]
open(sec_path, 'w', encoding='utf-8').write(sec_text)
patches.append(('Finding 5: weak passwords accepted', 'app/security.py', old_p5, NEW_P5))

# ---------------------------------------------------------------- finding 6
patch('app/forms.py',
      """        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError(ACCOUNT_TAKEN_MESSAGE)""",
      """        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError('That username is already taken.')""",
      'Finding 6: username enumeration')
patch('app/forms.py',
      """        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError(ACCOUNT_TAKEN_MESSAGE)""",
      """        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError('That email address is already registered.')""",
      'Finding 6: email enumeration')

# ---------------------------------------------------------------- finding 2
patch('app/models.py',
      """    __table_args__ = (
        db.UniqueConstraint('user_id', 'coupon_id', name='uq_user_coupon'),
    )""",
      """    # Phase 1 baseline: no unique constraint on (user_id, coupon_id).""",
      'Finding 2: coupon redeemed twice')

with open(os.path.join(DST, 'PHASE1_BASELINE_PATCHES.txt'), 'w', encoding='utf-8') as fh:
    fh.write('Reverted controls in this copy (each one restores the Phase 1 behaviour\n'
             'so the corresponding finding can be confirmed):\n\n')
    for label, relpath, old, new in patches:
        fh.write('=' * 70 + '\n%s  (%s)\n' % (label, relpath) + '=' * 70 + '\n')
        fh.write('--- removed ---\n' + old.strip() + '\n')
        fh.write('--- restored Phase 1 behaviour ---\n' + new.strip() + '\n\n')

print('wrote', DST, 'with', len(patches), 'reverted controls')
for label, relpath, _, _ in patches:
    print('  -', label, '->', relpath)
