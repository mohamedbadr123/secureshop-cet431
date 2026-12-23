import os

from flask import Flask, flash, redirect, request, render_template, session, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, current_user, logout_user
from flask_wtf.csrf import CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix
from config import Config

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()
login_manager.login_view = 'auth.login'
login_manager.login_message_category = 'warning'
login_manager.session_protection = 'strong'   # Important security setting


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    os.makedirs(app.instance_path, exist_ok=True)

    if app.config.get('TRUST_PROXY_HEADERS'):
        # Only trust the forwarding headers when a reverse proxy we control
        # sets them; otherwise a client could claim any scheme or address.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)

    @app.before_request
    def reject_revoked_sessions():
        """A signed cookie is not enough: the sign-in behind it must still be live.

        Flask keeps the session in the cookie, so a copy taken before logout used
        to keep working until it expired. Every sign-in now writes a row in
        app/models.py:SessionToken and logout revokes it; this is the check that
        makes the revocation bite on the next request.
        """
        if not current_user.is_authenticated:
            return None
        from app.security import revoke_session_token, session_is_live

        if session_is_live():
            return None
        revoke_session_token()
        logout_user()
        session.clear()
        flash('Your session has ended. Please sign in again.', 'warning')
        return redirect(url_for('auth.login', next=request.path))

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        response.headers.setdefault(
            'Content-Security-Policy',
            "default-src 'self'; img-src 'self' https:; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        if request.is_secure:
            response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
        # Account, cart and order pages must not sit in a shared browser cache.
        if current_user.is_authenticated:
            response.headers.setdefault('Cache-Control', 'no-store, private')
        return response

    # Register blueprints
    from app.routes.auth import bp as auth_bp
    app.register_blueprint(auth_bp, url_prefix='/auth')

    from app.routes.shop import bp as shop_bp
    app.register_blueprint(shop_bp)

    from app.routes.account import bp as account_bp
    app.register_blueprint(account_bp, url_prefix='/account')

    from app.routes.admin import bp as admin_bp
    app.register_blueprint(admin_bp, url_prefix='/admin')

    _register_error_handlers(app)

    # Create tables and seed data
    with app.app_context():
        db.create_all()
        _upgrade_existing_schema()
        _seed_data()
        _seed_demo_admin(app)

    return app


def _seed_demo_admin(app):
    """Course demo only: the fixed administrator login, whichever way the app starts.

    This lives in the factory on purpose. `python run.py`, `flask run` and a
    WSGI server that imports `create_app` all produce the same working account,
    which is what the submission needs. `SECURESHOP_DEMO_ADMIN=0` disables it,
    and the account itself is documented as a residual risk in the README.
    """
    from app.demo_admin import demo_admin_enabled, seed_demo_admin

    if not demo_admin_enabled():
        return
    seed_demo_admin(app, quiet=bool(app.config.get('TESTING')))


def _register_error_handlers(app):
    """Plain error pages: no stack traces, no framework internals."""

    def render_error(code, title, message):
        return render_template('errors/error.html', code=code, title=title,
                               message=message), code

    @app.errorhandler(400)
    def bad_request(error):
        return render_error(400, 'Bad request',
                            'The request could not be processed. Reload the page and try again.')

    @app.errorhandler(403)
    def forbidden(error):
        return render_error(403, 'Not allowed', 'You do not have access to this page.')

    @app.errorhandler(404)
    def not_found(error):
        return render_error(404, 'Not found', 'That page does not exist.')

    @app.errorhandler(413)
    def too_large(error):
        return render_error(413, 'Request too large',
                            'That request was larger than this app accepts.')

    @app.errorhandler(429)
    def rate_limited(error):
        return render_error(429, 'Too many attempts',
                            'Too many attempts in a short time. Wait a few minutes and try again.')

    @app.errorhandler(500)
    def server_error(error):
        db.session.rollback()
        return render_error(500, 'Something went wrong',
                            'The server hit an unexpected error. Nothing was charged.')


def _upgrade_existing_schema():
    """Add columns introduced after the first release to an existing SQLite DB.

    `db.create_all()` creates missing tables but never alters existing ones, so
    a database made by the Phase 1 build would be missing `coupons.is_public`.
    This is a one-line ALTER per column instead of pulling in a migration tool.
    """
    from sqlalchemy import inspect, text

    inspector = inspect(db.engine)
    if 'coupons' not in inspector.get_table_names():
        return
    columns = {column['name'] for column in inspector.get_columns('coupons')}
    if 'is_public' not in columns:
        db.session.execute(text(
            'ALTER TABLE coupons ADD COLUMN is_public BOOLEAN NOT NULL DEFAULT 0'))
        db.session.commit()


def _seed_data():
    """Create sample catalog data and an optional operator-configured admin."""
    from app.models import User, Product, Coupon, CouponRedemption

    # Never ship a working admin password in source. Operators can create the
    # initial admin through environment variables on a trusted first run.
    admin_username = os.environ.get('BOOTSTRAP_ADMIN_USERNAME', '').strip()
    admin_email = os.environ.get('BOOTSTRAP_ADMIN_EMAIL', '').strip().lower()
    admin_password = os.environ.get('BOOTSTRAP_ADMIN_PASSWORD', '')
    if admin_username and admin_email and len(admin_password) >= 12:
        if not User.query.filter_by(is_admin=True).first():
            admin = User(username=admin_username, email=admin_email,
                         full_name='Site Administrator', is_admin=True,
                         is_confirmed=True, store_credit=0)
            admin.set_password(admin_password)
            db.session.add(admin)

    # Phase 2 coupons. WELCOME10 and SIGNUP30 are private: they are issued to
    # an account (user_coupons) and cannot be used by anyone else. Only the
    # newsletter code is public, because the signup form is open to visitors.
    catalogue = [
        ('WELCOME10', 10, False, 100.0),
        ('SIGNUP30', 30, False, 100.0),
        ('NEWSLETTER15', 15, True, 50.0),
    ]
    for code, percent, is_public, cap in catalogue:
        coupon = Coupon.query.filter_by(code=code).first()
        if coupon is None:
            db.session.add(Coupon(code=code, discount_percent=percent,
                                  is_one_time_per_user=True, is_active=True,
                                  is_public=is_public, max_discount_amount=cap))
        else:
            coupon.is_public = is_public
            coupon.discount_percent = percent
            coupon.max_discount_amount = cap
            coupon.is_active = True

    # NEWCUST5 was removed in Phase 2. Delete it when nothing references it,
    # otherwise just deactivate it so redemption history stays readable.
    legacy = Coupon.query.filter_by(code='NEWCUST5').first()
    if legacy is not None:
        if CouponRedemption.query.filter_by(coupon_id=legacy.id).count():
            legacy.is_active = False
        else:
            db.session.delete(legacy)

    # Sample products
    if Product.query.count() == 0:
        products = [
            Product(name='Wireless Headphones', description='Noise-cancelling over-ear headphones with 30h battery.',
                    price=89.99, stock=25, category='Electronics',
                    image_url='https://images.unsplash.com/photo-1505740420928-5e560c06d30e?w=400'),
            Product(name='Smart Watch', description='Fitness tracking, heart rate monitor, waterproof.',
                    price=149.99, stock=15, category='Electronics',
                    image_url='https://images.unsplash.com/photo-1523275335684-37898b6baf30?w=400'),
            Product(name='Cotton T-Shirt', description='Premium organic cotton, available in multiple colors.',
                    price=24.99, stock=50, category='Clothing',
                    image_url='https://images.unsplash.com/photo-1521572163474-6864f9cf17ab?w=400'),
            Product(name='Running Shoes', description='Lightweight running shoes with excellent cushioning.',
                    price=79.99, stock=30, category='Clothing',
                    image_url='https://images.unsplash.com/photo-1542291026-7eec264c27ff?w=400'),
            Product(name='Coffee Maker', description='Programmable 12-cup coffee maker with auto shut-off.',
                    price=59.99, stock=20, category='Home',
                    image_url='https://images.unsplash.com/photo-1517668808823-f563c4826424?w=400'),
            Product(name='Backpack', description='Durable laptop backpack with USB charging port.',
                    price=45.00, stock=40, category='Accessories',
                    image_url='https://images.unsplash.com/photo-1553062407-98eeb64c6a62?w=400'),
            Product(name='Bluetooth Speaker', description='Portable waterproof speaker with deep bass.',
                    price=39.99, stock=35, category='Electronics',
                    image_url='https://images.unsplash.com/photo-1608043152269-423dbba4e7e1?w=400'),
            Product(name='Desk Lamp', description='LED desk lamp with adjustable brightness and color temperature.',
                    price=29.99, stock=22, category='Home',
                    image_url='https://images.unsplash.com/photo-1507473885765-e6ed057f782c?w=400'),
        ]
        db.session.add_all(products)

    db.session.commit()
