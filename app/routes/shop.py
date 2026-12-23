from flask import Blueprint, render_template, redirect, url_for, flash, request, session
from flask_login import login_required, current_user
from sqlalchemy import delete, update
from sqlalchemy.exc import IntegrityError
from app import db
from app.models import (Product, CartItem, Order, OrderItem, Coupon, CouponRedemption,
                        NewsletterSubscriber, User, UserCoupon)
from app.forms import NewsletterForm
from app.security import limit, user_may_use_coupon, coupon_used_by

bp = Blueprint('shop', __name__)

CHECKOUT_LIMIT = 30          # place-order attempts per minute, per user
COUPON_ATTEMPT_LIMIT = 10    # coupon guesses per minute, per user


def _coupon_rejection_message():
    """One message for every rejection reason.

    Distinct messages ("invalid", "already used", "limit reached") turn the
    checkout form into an oracle for guessing which codes exist.
    """
    return 'That coupon code is not valid for this account.'


def get_applied_coupon(user):
    """Return the coupon currently held in the session, re-validated."""
    code = session.get('coupon_code')
    if not code:
        return None
    coupon = Coupon.query.filter_by(code=code, is_active=True).first()
    if not coupon:
        session.pop('coupon_code', None)
        return None

    if not user_may_use_coupon(user, coupon):
        session.pop('coupon_code', None)
        return None

    if (coupon.discount_percent < 1 or coupon.discount_percent > 50 or
            (coupon.max_total_uses is not None and coupon.used_count >= coupon.max_total_uses)):
        session.pop('coupon_code', None)
        return None

    # Already used by this user?
    if coupon.is_one_time_per_user and coupon_used_by(user, coupon):
        session.pop('coupon_code', None)
        return None

    return coupon


def calculate_discount(subtotal, coupon):
    """Server-side discount calculation with hard caps."""
    if not coupon:
        return 0.0
    discount = round(subtotal * (coupon.discount_percent / 100.0), 2)
    if coupon.max_discount_amount is not None:
        discount = min(discount, coupon.max_discount_amount)
    # Global safety cap (example: never more than 50% or $200)
    discount = min(discount, subtotal * 0.5, 200.0)
    return round(discount, 2)


@bp.route('/')
def index():
    page = request.args.get('page', 1, type=int)
    q = request.args.get('q', '', type=str).strip()[:100]
    category = request.args.get('category', '', type=str).strip()[:64]

    query = Product.query.filter_by(is_active=True)

    if q:
        # Safe search using ORM (prevents SQL Injection)
        query = query.filter(
            db.or_(
                Product.name.ilike(f'%{q}%'),
                Product.description.ilike(f'%{q}%')
            )
        )

    if category:
        query = query.filter_by(category=category)

    products = query.order_by(Product.created_at.desc()).paginate(
        page=max(1, page), per_page=12, error_out=False
    )

    categories = db.session.query(Product.category).filter_by(is_active=True).distinct().all()
    categories = [c[0] for c in categories if c[0]]

    return render_template('shop/index.html',
                           products=products,
                           categories=categories,
                           current_q=q,
                           current_category=category,
                           title='Home')


@bp.route('/product/<int:id>')
def product_detail(id):
    product = Product.query.get_or_404(id)
    if not product.is_active and (not current_user.is_authenticated or not current_user.is_admin):
        flash('Product not available.', 'warning')
        return redirect(url_for('shop.index'))
    return render_template('shop/product_detail.html', product=product, title=product.name)


@bp.route('/cart')
@login_required
def cart():
    items = CartItem.query.filter_by(user_id=current_user.id).all()
    total = sum(item.subtotal() for item in items)
    return render_template('shop/cart.html', items=items, total=total, title='Shopping Cart')


@bp.route('/cart/add/<int:product_id>', methods=['POST'])
@login_required
def add_to_cart(product_id):
    product = Product.query.get_or_404(product_id)
    if not product.is_active or product.stock < 1:
        flash('Product is not available.', 'warning')
        return redirect(url_for('shop.product_detail', id=product_id))

    quantity = request.form.get('quantity', 1, type=int) or 1
    quantity = max(1, quantity)
    if quantity > product.stock:
        quantity = product.stock

    item = CartItem.query.filter_by(user_id=current_user.id, product_id=product_id).first()
    if item:
        item.quantity = min(item.quantity + quantity, product.stock)
        db.session.commit()
    else:
        item = CartItem(user_id=current_user.id, product_id=product_id, quantity=quantity)
        db.session.add(item)
        try:
            db.session.commit()
        except IntegrityError:
            # Two "add to cart" clicks raced each other; the unique constraint
            # on (user_id, product_id) kept one row. Fold the quantity in.
            db.session.rollback()
            item = CartItem.query.filter_by(user_id=current_user.id,
                                            product_id=product_id).first()
            if item:
                item.quantity = min(item.quantity + quantity, product.stock)
                db.session.commit()

    flash(f'Added {product.name} to cart.', 'success')
    return redirect(url_for('shop.cart'))


@bp.route('/cart/update/<int:item_id>', methods=['POST'])
@login_required
def update_cart(item_id):
    item = CartItem.query.get_or_404(item_id)

    # IDOR protection: only the owner can modify their cart
    if item.user_id != current_user.id:
        flash('Access denied.', 'danger')
        return redirect(url_for('shop.cart'))

    quantity = request.form.get('quantity', 1, type=int) or 1
    if quantity < 1 or item.product.stock < 1:
        db.session.delete(item)
        flash('Item removed from cart.', 'info')
    else:
        if quantity > item.product.stock:
            quantity = item.product.stock
        item.quantity = quantity
        flash('Cart updated.', 'success')

    db.session.commit()
    return redirect(url_for('shop.cart'))


@bp.route('/cart/remove/<int:item_id>', methods=['POST'])
@login_required
def remove_from_cart(item_id):
    item = CartItem.query.get_or_404(item_id)

    # IDOR protection
    if item.user_id != current_user.id:
        flash('Access denied.', 'danger')
        return redirect(url_for('shop.cart'))

    db.session.delete(item)
    db.session.commit()
    flash('Item removed from cart.', 'info')
    return redirect(url_for('shop.cart'))


def _cart_lines(user_id):
    """Snapshot the cart as plain values.

    Once the cart rows are deleted inside the checkout transaction, touching
    the ORM objects again is asking for a surprise refresh. Plain dictionaries
    keep the rest of the flow simple.
    """
    items = CartItem.query.filter_by(user_id=user_id).all()
    return items, [{
        'product_id': item.product_id,
        'quantity': item.quantity,
        'price': item.product.price,
        'name': item.product.name,
    } for item in items]


@bp.route('/checkout', methods=['GET', 'POST'])
@login_required
def checkout():
    items, lines = _cart_lines(current_user.id)
    if not items:
        flash('Your cart is empty.', 'warning')
        return redirect(url_for('shop.cart'))

    # Repair stale carts before calculating a payable amount.
    unavailable = [item for item in items if not item.product.is_active or item.product.stock < 1]
    if unavailable:
        for item in unavailable:
            db.session.delete(item)
        db.session.commit()
        flash('Unavailable items were removed from your cart. Review it before checkout.', 'warning')
        return redirect(url_for('shop.cart'))

    subtotal = round(sum(line['price'] * line['quantity'] for line in lines), 2)
    applied_coupon = get_applied_coupon(current_user)
    discount = calculate_discount(subtotal, applied_coupon)
    total = round(subtotal - discount, 2)

    if request.method == 'POST':
        # ---- Apply coupon ----
        code = request.form.get('coupon_code', '').strip().upper()
        if code and 'place_order' not in request.form:
            if not limit('coupon', COUPON_ATTEMPT_LIMIT, 60, key=str(current_user.id)):
                flash('Too many coupon attempts. Wait a minute and try again.', 'danger')
                return redirect(url_for('shop.checkout'))

            coupon = Coupon.query.filter_by(code=code, is_active=True).first()
            if coupon is None or not user_may_use_coupon(current_user, coupon):
                flash(_coupon_rejection_message(), 'danger')
            elif coupon.is_one_time_per_user and coupon_used_by(current_user, coupon):
                flash('You have already used this coupon.', 'danger')
            elif coupon.max_total_uses is not None and coupon.used_count >= coupon.max_total_uses:
                flash(_coupon_rejection_message(), 'danger')
            elif coupon.discount_percent < 1 or coupon.discount_percent > 50:
                flash(_coupon_rejection_message(), 'danger')
            else:
                # Only allow ONE coupon at a time
                session['coupon_code'] = coupon.code
                flash(f'Coupon {coupon.code} applied!', 'success')
            return redirect(url_for('shop.checkout'))

        if not limit('checkout', CHECKOUT_LIMIT, 60, key=str(current_user.id)):
            flash('Too many checkout attempts. Wait a minute and try again.', 'danger')
            return redirect(url_for('shop.checkout'))

        return _place_order(lines, subtotal, applied_coupon, discount, total)

    # Coupons issued to this account that can still be used, so the customer
    # does not have to remember the code.
    usable_coupons = [
        grant.coupon for grant in UserCoupon.query.filter_by(user_id=current_user.id).all()
        if grant.coupon.is_active and not coupon_used_by(current_user, grant.coupon)
    ]

    return render_template('shop/checkout.html',
                           items=items,
                           subtotal=subtotal,
                           discount=discount,
                           total=total,
                           applied_coupon=applied_coupon,
                           usable_coupons=usable_coupons,
                           title='Checkout')


def _place_order(lines, subtotal, applied_coupon, discount, total):
    """Create the order inside one transaction, with atomic stock and credit.

    The Phase 1 code read the balance, then wrote it back. Six parallel POSTs
    could therefore place six orders against one balance and one stock count.
    Every mutation below is a conditional UPDATE whose rowcount is checked, so
    the database itself decides who wins.
    """
    # 1. Claim the cart. Only one request can delete these rows, so a double
    #    submit finds an empty cart and stops here.
    deleted = db.session.execute(
        delete(CartItem)
        .where(CartItem.user_id == current_user.id)
        .execution_options(synchronize_session=False)
    ).rowcount
    if deleted != len(lines):
        db.session.rollback()
        flash('Your cart changed while you were checking out. Review it and try again.', 'warning')
        return redirect(url_for('shop.cart'))

    # 2. Take the money, but only if it is still there.
    charged = db.session.execute(
        update(User)
        .where(User.id == current_user.id, User.store_credit >= total)
        .values(store_credit=User.store_credit - total)
        .execution_options(synchronize_session=False)
    )
    if charged.rowcount != 1:
        db.session.rollback()
        flash('Insufficient store credit.', 'danger')
        return redirect(url_for('shop.checkout'))

    # 3. Take the stock, line by line, never below zero.
    for line in lines:
        moved = db.session.execute(
            update(Product)
            .where(Product.id == line['product_id'],
                   Product.is_active.is_(True),
                   Product.stock >= line['quantity'])
            .values(stock=Product.stock - line['quantity'])
            .execution_options(synchronize_session=False)
        )
        if moved.rowcount != 1:
            db.session.rollback()
            flash(f"Not enough stock for {line['name']}.", 'danger')
            return redirect(url_for('shop.cart'))

    # 4. Create the order.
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

    # 5. Record the redemption. The unique (user_id, coupon_id) constraint is
    #    the last line of defence against using one coupon twice at once.
    if applied_coupon:
        db.session.add(CouponRedemption(
            user_id=current_user.id,
            coupon_id=applied_coupon.id,
            order_id=order.id
        ))
        db.session.execute(
            update(Coupon)
            .where(Coupon.id == applied_coupon.id)
            .values(used_count=Coupon.used_count + 1)
            .execution_options(synchronize_session=False)
        )

    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        session.pop('coupon_code', None)
        flash('That coupon has already been used on another order. Nothing was charged.',
              'danger')
        return redirect(url_for('shop.checkout'))

    session.pop('coupon_code', None)
    flash(f'Order #{order.id} placed successfully! Total: ${total:.2f}', 'success')
    return redirect(url_for('account.orders'))


@bp.route('/checkout/remove-coupon', methods=['POST'])
@login_required
def remove_coupon():
    session.pop('coupon_code', None)
    flash('Coupon removed.', 'info')
    return redirect(url_for('shop.checkout'))


@bp.route('/newsletter', methods=['POST'])
def newsletter_signup():
    form = NewsletterForm()
    if form.validate_on_submit():
        if not limit('newsletter', 5, 60 * 60):
            flash('Too many signups from this address. Try again later.', 'danger')
            return redirect(url_for('shop.index'))

        email = form.email.data.lower().strip()
        existing = NewsletterSubscriber.query.filter_by(email=email).first()
        if existing:
            # Same message as a new signup: do not confirm whether an address
            # is already on the list.
            flash('Thanks! If that address was not subscribed yet, it is now.', 'info')
        else:
            coupon_code = 'NEWSLETTER15'
            coupon = Coupon.query.filter_by(code=coupon_code).first()
            if not coupon:
                coupon = Coupon(
                    code=coupon_code,
                    discount_percent=15,
                    is_one_time_per_user=True,
                    is_active=True,
                    is_public=True,
                    max_discount_amount=50.0
                )
                db.session.add(coupon)

            sub = NewsletterSubscriber(email=email, coupon_issued=coupon_code)
            db.session.add(sub)
            db.session.commit()
            flash(f'Thanks for subscribing! Use coupon code: {coupon_code}', 'success')
    else:
        flash('Please enter a valid email.', 'danger')
    return redirect(url_for('shop.index'))
