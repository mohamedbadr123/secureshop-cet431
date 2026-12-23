from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import UserMixin
from app import db, login_manager


class User(UserMixin, db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    full_name = db.Column(db.String(120))
    is_admin = db.Column(db.Boolean, default=False)
    is_confirmed = db.Column(db.Boolean, default=False)   # Simple confirmation flag for Phase 1
    store_credit = db.Column(db.Float, default=1000.00)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    orders = db.relationship('Order', backref='customer', lazy='dynamic')
    cart_items = db.relationship('CartItem', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    coupons = db.relationship('UserCoupon', backref='user', lazy='dynamic',
                              cascade='all, delete-orphan')

    def set_password(self, password):
        """Hash password using Werkzeug (secure)"""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f'<User {self.username}>'


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


class Product(db.Model):
    __tablename__ = 'products'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text)
    price = db.Column(db.Float, nullable=False)
    stock = db.Column(db.Integer, default=0)
    category = db.Column(db.String(64), default='General')
    image_url = db.Column(db.String(256), default='https://via.placeholder.com/300x200?text=Product')
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Product {self.name}>'


class CartItem(db.Model):
    __tablename__ = 'cart_items'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False)
    quantity = db.Column(db.Integer, default=1)

    product = db.relationship('Product')

    __table_args__ = (
        # One row per product per cart. Without this, two concurrent
        # "add to cart" requests could create duplicate rows for the same
        # product and the checkout would decrement stock twice for one line.
        db.UniqueConstraint('user_id', 'product_id', name='uq_cart_user_product'),
    )

    def subtotal(self):
        return round(self.product.price * self.quantity, 2)


class Order(db.Model):
    __tablename__ = 'orders'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    total_amount = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(32), default='Completed')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # New fields for Phase 1 coupon defense
    coupon_code = db.Column(db.String(32), nullable=True)
    discount_amount = db.Column(db.Float, default=0.0)

    items = db.relationship('OrderItem', backref='order', lazy='dynamic', cascade='all, delete-orphan')


class OrderItem(db.Model):
    __tablename__ = 'order_items'

    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey('orders.id'), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    price_at_purchase = db.Column(db.Float, nullable=False)

    product = db.relationship('Product')


class Coupon(db.Model):
    __tablename__ = 'coupons'

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    discount_percent = db.Column(db.Integer, default=10)          # 1-90
    max_discount_amount = db.Column(db.Float, nullable=True)      # optional hard cap in $
    is_active = db.Column(db.Boolean, default=True)
    is_one_time_per_user = db.Column(db.Boolean, default=True)    # most important for Lab 2
    max_total_uses = db.Column(db.Integer, nullable=True)         # None = unlimited
    # A public code can be typed by any signed-in account (newsletter, promos).
    # A private code only works for accounts it was issued to (see UserCoupon).
    is_public = db.Column(db.Boolean, default=False, nullable=False)
    used_count = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    redemptions = db.relationship('CouponRedemption', backref='coupon', lazy='dynamic')


class CouponRedemption(db.Model):
    """Tracks which user used which coupon (prevents re-use & alternating attacks)."""
    __tablename__ = 'coupon_redemptions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    coupon_id = db.Column(db.Integer, db.ForeignKey('coupons.id'), nullable=False)
    order_id = db.Column(db.Integer, db.ForeignKey('orders.id'), nullable=True)
    redeemed_at = db.Column(db.DateTime, default=datetime.utcnow)

    __table_args__ = (
        db.UniqueConstraint('user_id', 'coupon_id', name='uq_user_coupon'),
    )


class UserCoupon(db.Model):
    """A coupon issued to one account (Phase 2).

    One row per (user, coupon, reason). The unique constraint is what makes
    issuance idempotent: logging in a hundred times cannot mint a hundred
    coupons, and it cannot be farmed by logging out and back in.
    """
    __tablename__ = 'user_coupons'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    coupon_id = db.Column(db.Integer, db.ForeignKey('coupons.id'), nullable=False)
    reason = db.Column(db.String(32), nullable=False)      # signup | first_login
    issued_at = db.Column(db.DateTime, default=datetime.utcnow)

    coupon = db.relationship('Coupon')

    __table_args__ = (
        db.UniqueConstraint('user_id', 'coupon_id', 'reason', name='uq_user_coupon_reason'),
    )


class SessionToken(db.Model):
    """One row per signed-in browser, so logout can revoke a copied cookie.

    Flask's session cookie is signed, not stored: the server keeps no record of
    it, so a copy taken before logout stays valid until it expires. Every
    sign-in now also writes a row here and puts its value in the session, and
    every request checks that the row is still live. Logout marks the row
    revoked, which is what makes a copied cookie useless.
    """

    __tablename__ = 'session_tokens'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False,
                        index=True)
    token = db.Column(db.String(64), nullable=False, unique=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    revoked_at = db.Column(db.DateTime, nullable=True)
    user_agent = db.Column(db.String(200))

    def is_live(self, lifetime_seconds):
        if self.revoked_at is not None:
            return False
        age = (datetime.utcnow() - self.created_at).total_seconds()
        return age < lifetime_seconds


class NewsletterSubscriber(db.Model):
    __tablename__ = 'newsletter_subscribers'

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    coupon_issued = db.Column(db.String(32), nullable=True)
    subscribed_at = db.Column(db.DateTime, default=datetime.utcnow)
