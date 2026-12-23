"""The demonstration administrator account (course submission only).

SecureShop normally ships no account with a published password: an operator
creates the first administrator once from the BOOTSTRAP_ADMIN_* environment
variables, and that path refuses any password shorter than 12 characters. The
CET431 submission needs a fixed login so the project can be marked without
setting anything up first, so this module creates it.

How it is wired:

* `create_app()` calls `seed_demo_admin()` at the end of startup, after the
  tables and the sample catalogue exist. That means every way of starting the
  application produces the same account: `python run.py`, `flask run`, or a
  WSGI server importing the factory.
* `SECURESHOP_DEMO_ADMIN=0` turns it off. The default is on for this build.
* `seed_admin.py` in the project root is a thin command-line wrapper around the
  same function, for resetting the account on demand.
* The function is idempotent: it creates the account when it is missing,
  promotes it and resets its password when it exists, and prints the working
  credentials once so the operator can see that it happened.

The password is written with `User.set_password()` (Werkzeug scrypt), the same
storage as every other account. Only the composition policy is skipped, because
a fixed demo credential cannot satisfy a policy that rejects dictionary words
and the account's own name.

This is a deliberate, documented exception for coursework. Delete this module
and its call in `app/__init__.py`, and delete the account, before the
application is used for anything real.
"""

import os

DEMO_ADMIN_USERNAME = 'admin'
DEMO_ADMIN_EMAIL = 'admin@secureshop.local'
DEMO_ADMIN_PASSWORD = 'Admin1234'

#: Set SECURESHOP_DEMO_ADMIN=0 to stop the account being created at startup.
DEMO_FLAG = 'SECURESHOP_DEMO_ADMIN'

#: Reason recorded on the coupon grants this module issues.
DEMO_COUPON_REASON = 'demo_admin'

#: The demo administrator starts with the same store credit as a new account,
#: so the coupons it holds can actually be tried at checkout.
DEMO_ADMIN_CREDIT = 1000.00


def demo_admin_enabled():
    return os.environ.get(DEMO_FLAG, '1').strip().lower() not in {'0', 'false', 'no', 'off'}


def seed_demo_admin(app=None, quiet=False):
    """Create, promote or reset the demo administrator. Returns the username."""
    from app import db
    from app.models import User

    if app is None:
        from app import create_app
        app = create_app()

    with app.app_context():
        user = User.query.filter_by(username=DEMO_ADMIN_USERNAME).first()
        if user is None:
            user = User(username=DEMO_ADMIN_USERNAME,
                        email=DEMO_ADMIN_EMAIL,
                        full_name='Site Administrator',
                        is_admin=True,
                        is_confirmed=True,
                        store_credit=DEMO_ADMIN_CREDIT)
            db.session.add(user)
            action = 'created'
        else:
            # The account already exists: make it usable as the demo
            # administrator whatever state a previous run left it in.
            if user.email != DEMO_ADMIN_EMAIL and not User.query.filter_by(
                    email=DEMO_ADMIN_EMAIL).first():
                user.email = DEMO_ADMIN_EMAIL
            user.is_admin = True
            user.is_confirmed = True
            user.store_credit = DEMO_ADMIN_CREDIT
            action = 'reset'

        user.set_password(DEMO_ADMIN_PASSWORD)
        db.session.commit()

        granted = grant_all_coupons(user)

        # A fresh process starts with empty counters, but clear them anyway so a
        # previous run's failed attempts can never lock the demo account out.
        from app.security import limiter
        limiter.clear()

        if not quiet:
            print('[SecureShop] Demo administrator %s: username %r, password %r '
                  '(sign in at /auth/login, then open /admin). Set %s=0 to disable.'
                  % (action, DEMO_ADMIN_USERNAME, DEMO_ADMIN_PASSWORD, DEMO_FLAG))
            if granted:
                print('[SecureShop] %d coupon(s) granted to %s.'
                      % (granted, DEMO_ADMIN_USERNAME))
    return DEMO_ADMIN_USERNAME


def grant_all_coupons(user):
    """Give the demo administrator every active coupon, once.

    A coupon is normally issued to one account (SIGNUP30 at registration,
    WELCOME10 at first sign-in) or is public. The demo administrator is given a
    grant for every coupon that exists, so My Coupons and the checkout page show
    them all and each one can be tried. Issuance checks for an existing grant of
    the same coupon on the account before inserting, so a restart adds nothing
    and a coupon granted for another reason is not granted twice.

    Coupons an administrator creates later are granted on the next start.
    """
    from app import db
    from app.models import Coupon, UserCoupon

    issued = 0
    for coupon in Coupon.query.filter_by(is_active=True).all():
        existing = UserCoupon.query.filter_by(user_id=user.id, coupon_id=coupon.id).first()
        if existing is not None:
            continue
        db.session.add(UserCoupon(user_id=user.id, coupon_id=coupon.id,
                                  reason=DEMO_COUPON_REASON))
        issued += 1
    if issued:
        try:
            db.session.commit()
        except Exception:          # a concurrent start already inserted them
            db.session.rollback()
            return 0
    return issued
