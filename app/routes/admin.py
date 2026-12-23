from functools import wraps
from flask import Blueprint, render_template, redirect, url_for, flash, abort
from flask_login import login_required, current_user
from app import db
from app.models import User, Product, Coupon, Order
from app.forms import ProductForm, CouponForm

bp = Blueprint('admin', __name__)


def admin_required(f):
    """Decorator: only allow admin users."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated_function


@bp.route('/')
@login_required
@admin_required
def dashboard():
    stats = {
        'users': User.query.count(),
        'products': Product.query.count(),
        'orders': Order.query.count(),
        'coupons': Coupon.query.count()
    }
    recent_orders = Order.query.order_by(Order.created_at.desc()).limit(5).all()
    return render_template('admin/dashboard.html', stats=stats, recent_orders=recent_orders, title='Admin Dashboard')


# ---------- Products ----------
@bp.route('/products')
@login_required
@admin_required
def products():
    products = Product.query.order_by(Product.created_at.desc()).all()
    return render_template('admin/products.html', products=products, title='Manage Products')


@bp.route('/products/new', methods=['GET', 'POST'])
@login_required
@admin_required
def product_new():
    form = ProductForm()
    if form.validate_on_submit():
        product = Product(
            name=form.name.data,
            description=form.description.data,
            price=form.price.data,
            stock=form.stock.data,
            category=form.category.data or 'General',
            image_url=form.image_url.data or 'https://via.placeholder.com/300x200?text=Product',
            is_active=form.is_active.data
        )
        db.session.add(product)
        db.session.commit()
        flash('Product created successfully.', 'success')
        return redirect(url_for('admin.products'))
    return render_template('admin/product_form.html', form=form, title='Add Product')


@bp.route('/products/<int:id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def product_edit(id):
    product = Product.query.get_or_404(id)
    form = ProductForm(obj=product)
    if form.validate_on_submit():
        product.name = form.name.data
        product.description = form.description.data
        product.price = form.price.data
        product.stock = form.stock.data
        product.category = form.category.data or 'General'
        product.image_url = form.image_url.data or product.image_url
        product.is_active = form.is_active.data
        db.session.commit()
        flash('Product updated successfully.', 'success')
        return redirect(url_for('admin.products'))
    return render_template('admin/product_form.html', form=form, product=product, title='Edit Product')


@bp.route('/products/<int:id>/delete', methods=['POST'])
@login_required
@admin_required
def product_delete(id):
    product = Product.query.get_or_404(id)
    # Keep historical order-item foreign keys intact; hide the item from sale.
    product.is_active = False
    db.session.commit()
    flash('Product deleted.', 'info')
    return redirect(url_for('admin.products'))


# ---------- Users ----------
@bp.route('/users')
@login_required
@admin_required
def users():
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template('admin/users.html', users=users, title='Manage Users')


@bp.route('/users/<int:id>/toggle-admin', methods=['POST'])
@login_required
@admin_required
def toggle_admin(id):
    user = User.query.get_or_404(id)
    if user.id == current_user.id:
        flash('You cannot change your own admin status.', 'warning')
        return redirect(url_for('admin.users'))

    # Never leave the store without an administrator.
    if user.is_admin and User.query.filter_by(is_admin=True).count() <= 1:
        flash('That is the only administrator account. Promote someone else first.',
              'warning')
        return redirect(url_for('admin.users'))

    user.is_admin = not user.is_admin
    db.session.commit()
    flash(f'Admin status updated for {user.username}.', 'success')
    return redirect(url_for('admin.users'))


# ---------- Coupons ----------
@bp.route('/coupons')
@login_required
@admin_required
def coupons():
    coupons = Coupon.query.order_by(Coupon.created_at.desc()).all()
    return render_template('admin/coupons.html', coupons=coupons, title='Manage Coupons')


@bp.route('/coupons/new', methods=['GET', 'POST'])
@login_required
@admin_required
def coupon_new():
    form = CouponForm()
    if form.validate_on_submit():
        code = form.code.data.upper()
        if Coupon.query.filter_by(code=code).first():
            flash('Coupon code already exists.', 'danger')
            return redirect(url_for('admin.coupon_new'))
        coupon = Coupon(
            code=code,
            discount_percent=form.discount_percent.data,
            is_public=form.is_public.data,
            is_active=form.is_active.data
        )
        db.session.add(coupon)
        db.session.commit()
        flash('Coupon created.', 'success')
        return redirect(url_for('admin.coupons'))
    return render_template('admin/coupon_form.html', form=form, title='Add Coupon')


@bp.route('/coupons/<int:id>/delete', methods=['POST'])
@login_required
@admin_required
def coupon_delete(id):
    coupon = Coupon.query.get_or_404(id)
    # Preserve redemption history and disable future uses.
    coupon.is_active = False
    db.session.commit()
    flash('Coupon deleted.', 'info')
    return redirect(url_for('admin.coupons'))
