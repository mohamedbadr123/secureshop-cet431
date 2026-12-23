from flask import Blueprint, render_template, redirect, url_for, flash, request
from sqlalchemy.exc import IntegrityError
from flask_login import login_required, current_user
from app import db
from app.models import Order, User, UserCoupon, Coupon
from app.forms import ProfileForm, ChangePasswordForm
from app.security import limit, coupon_used_by

bp = Blueprint('account', __name__)


@bp.route('/')
@login_required
def index():
    return render_template('account/index.html', title='My Account')


@bp.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileForm(obj=current_user)
    if form.validate_on_submit():
        email = form.email.data.strip().lower()

        # Changing the address on the account is a security-relevant change:
        # it is where password resets would go. Ask for the current password,
        # so a borrowed session cannot silently take the account over.
        if email != current_user.email:
            if not form.current_password.data or not current_user.check_password(
                    form.current_password.data):
                flash('Enter your current password to change your email address.', 'danger')
                return redirect(url_for('account.profile'))

            existing = User.query.filter_by(email=email).first()
            if existing:
                flash('That email address is not available.', 'danger')
                return redirect(url_for('account.profile'))

        current_user.full_name = form.full_name.data
        current_user.email = email
        try:
            db.session.commit()
        except IntegrityError:
            # Someone else took that address between the check above and the
            # write. The unique constraint decides it; answer like the check does.
            db.session.rollback()
            flash('That email address is not available.', 'danger')
            return redirect(url_for('account.profile'))
        flash('Profile updated successfully.', 'success')
        return redirect(url_for('account.profile'))

    return render_template('account/profile.html', form=form, title='Edit Profile')


@bp.route('/password', methods=['GET', 'POST'])
@login_required
def password():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not limit('password_change', 5, 15 * 60, key=str(current_user.id)):
            flash('Too many attempts. Wait a few minutes and try again.', 'danger')
            return redirect(url_for('account.password'))

        if not current_user.check_password(form.current_password.data):
            flash('Current password is incorrect.', 'danger')
            return redirect(url_for('account.password'))

        if form.current_password.data == form.password.data:
            flash('Choose a password different from the current one.', 'danger')
            return redirect(url_for('account.password'))

        current_user.set_password(form.password.data)
        db.session.commit()
        flash('Password changed.', 'success')
        return redirect(url_for('account.index'))

    return render_template('account/password.html', form=form, title='Change Password')


@bp.route('/coupons')
@login_required
def coupons():
    """Coupons issued to this account (Phase 2)."""
    grants = (UserCoupon.query
              .filter_by(user_id=current_user.id)
              .join(Coupon, UserCoupon.coupon_id == Coupon.id)
              .order_by(UserCoupon.issued_at.desc())
              .all())
    rows = [{
        'grant': grant,
        'coupon': grant.coupon,
        'used': coupon_used_by(current_user, grant.coupon),
        'usable': grant.coupon.is_active and not coupon_used_by(current_user, grant.coupon),
    } for grant in grants]
    return render_template('account/coupons.html', rows=rows, title='My Coupons')


@bp.route('/orders')
@login_required
def orders():
    # Only show the current user's orders (IDOR protection)
    user_orders = Order.query.filter_by(user_id=current_user.id)\
                             .order_by(Order.created_at.desc()).all()
    return render_template('account/orders.html', orders=user_orders, title='My Orders')


@bp.route('/orders/<int:order_id>')
@login_required
def order_detail(order_id):
    order = Order.query.get_or_404(order_id)

    # Critical IDOR protection
    if order.user_id != current_user.id and not current_user.is_admin:
        flash('Access denied. You can only view your own orders.', 'danger')
        return redirect(url_for('account.orders'))

    return render_template('account/order_detail.html', order=order, title=f'Order #{order.id}')
