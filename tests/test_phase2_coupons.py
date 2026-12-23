import re
import unittest

from config import Config
from app import create_app, db
from app.models import User, Product, Coupon, UserCoupon, CouponRedemption, Order
from app.security import (password_problems, issue_signup_coupon, issue_first_login_coupon,
                          limiter, SIGNUP_COUPON, FIRST_LOGIN_COUPON)


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = 'test-secret-key-phase-2-coupons'
    SQLALCHEMY_DATABASE_URI = 'sqlite://'
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = None


PASSWORD = 'Str0ng-Passw0rd-9x'


class Phase2CouponTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(TestConfig)
        self.client = self.app.test_client()
        limiter.clear()          # the limiter is process-wide; start each test clean

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def csrf_token(response):
        match = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', response.data)
        if not match:
            raise AssertionError('The rendered page did not include a CSRF token.')
        return match.group(1).decode()

    def register(self, username, email=None):
        email = email or '%s@gmail.com' % username
        token = self.csrf_token(self.client.get('/auth/register'))
        return self.client.post('/auth/register', data={
            'csrf_token': token, 'username': username, 'email': email,
            'full_name': username, 'password': PASSWORD, 'password2': PASSWORD,
        }, follow_redirects=True)

    def login(self, username, password=PASSWORD):
        token = self.csrf_token(self.client.get('/auth/login'))
        return self.client.post('/auth/login', data={
            'csrf_token': token, 'username': username, 'password': password,
        }, follow_redirects=True)

    def logout(self):
        token = self.csrf_token(self.client.get('/'))
        return self.client.post('/auth/logout', data={'csrf_token': token},
                                follow_redirects=True)

    def grants(self, username):
        """(code, reason) pairs for the coupons issued to an account."""
        with self.app.app_context():
            user = User.query.filter_by(username=username).first()
            rows = (UserCoupon.query.filter_by(user_id=user.id)
                    .join(Coupon, UserCoupon.coupon_id == Coupon.id).all())
            return sorted((grant.coupon.code, grant.reason) for grant in rows)

    def add_to_cart(self, product_id, quantity=1):
        token = self.csrf_token(self.client.get('/product/%d' % product_id))
        return self.client.post('/cart/add/%d' % product_id,
                                data={'csrf_token': token, 'quantity': str(quantity)})

    def apply_coupon(self, code):
        token = self.csrf_token(self.client.get('/checkout'))
        return self.client.post('/checkout', data={'csrf_token': token, 'coupon_code': code},
                                follow_redirects=True)

    def place_order(self):
        token = self.csrf_token(self.client.get('/checkout'))
        return self.client.post('/checkout', data={'csrf_token': token}, follow_redirects=True)

    # -- seed data -------------------------------------------------------
    def test_seeded_coupons(self):
        with self.app.app_context():
            codes = {c.code: c for c in Coupon.query.all()}
        self.assertIn('WELCOME10', codes)
        self.assertIn('SIGNUP30', codes)
        self.assertIn('NEWSLETTER15', codes)
        self.assertNotIn('NEWCUST5', codes, 'NEWCUST5 was removed in Phase 2')
        self.assertFalse(codes['WELCOME10'].is_public)
        self.assertFalse(codes['SIGNUP30'].is_public)
        self.assertTrue(codes['NEWSLETTER15'].is_public)
        self.assertEqual(codes['SIGNUP30'].discount_percent, 30)
        self.assertEqual(codes['WELCOME10'].discount_percent, 10)

    # -- issuance --------------------------------------------------------
    def test_registration_issues_signup30_once(self):
        response = self.register('newcust')
        self.assertIn(b'Registration successful', response.data)
        self.assertIn(b'SIGNUP30', response.data)

        self.assertEqual(self.grants('newcust'), [(SIGNUP_COUPON, 'signup')])

        # Issuing again is a no-op.
        with self.app.app_context():
            user = User.query.filter_by(username='newcust').first()
            self.assertIsNone(issue_signup_coupon(user))
            self.assertEqual(UserCoupon.query.filter_by(user_id=user.id).count(), 1)

    def test_first_login_issues_welcome10_once(self):
        self.register('loginuser')
        self.assertEqual([code for code, _ in self.grants('loginuser')], [SIGNUP_COUPON],
                         'registration issues SIGNUP30 only; WELCOME10 comes at sign-in')

        response = self.login('loginuser')
        self.assertIn(b'WELCOME10', response.data)
        self.assertEqual([code for code, _ in self.grants('loginuser')],
                         [SIGNUP_COUPON, FIRST_LOGIN_COUPON])

        # Log out and back in twice more: no second WELCOME10.
        for _ in range(2):
            self.logout()
            response = self.login('loginuser')
            self.assertNotIn(b'has been added to your account', response.data)
        self.assertEqual([code for code, _ in self.grants('loginuser')],
                         [SIGNUP_COUPON, FIRST_LOGIN_COUPON])

        with self.app.app_context():
            user = User.query.filter_by(username='loginuser').first()
            self.assertIsNone(issue_first_login_coupon(user))

    def test_grants_are_per_account(self):
        self.register('holder')
        self.login('holder')
        self.assertEqual([code for code, _ in self.grants('holder')],
                         [SIGNUP_COUPON, FIRST_LOGIN_COUPON])

        with self.app.app_context():
            other = User(username='other', email='other@gmail.com', is_confirmed=True)
            other.set_password(PASSWORD)
            db.session.add(other)
            db.session.commit()
            self.assertEqual(UserCoupon.query.filter_by(user_id=other.id).count(), 0)

    # -- redemption rules ------------------------------------------------
    def test_private_coupon_rejected_for_unissued_account(self):
        self.register('nosignin')
        self.login('nosignin')
        with self.app.app_context():
            user = User.query.filter_by(username='nosignin').first()
            # Pretend this account was never issued WELCOME10.
            UserCoupon.query.filter(UserCoupon.user_id == user.id,
                                    UserCoupon.coupon_id == Coupon.query.filter_by(
                                        code='WELCOME10').first().id).delete()
            db.session.commit()
            product_id = Product.query.first().id

        self.add_to_cart(product_id)
        response = self.apply_coupon('WELCOME10')
        self.assertIn(b'not valid for this account', response.data)
        self.assertNotIn(b'Coupon WELCOME10 applied', response.data)

    def test_public_coupon_accepted(self):
        self.register('publicuser')
        self.login('publicuser')
        with self.app.app_context():
            product_id = Product.query.first().id
        self.add_to_cart(product_id)
        response = self.apply_coupon('NEWSLETTER15')
        self.assertIn(b'Coupon NEWSLETTER15 applied', response.data)

    def test_checkout_applies_discount_and_consumes_coupon(self):
        self.register('buyer')
        self.login('buyer')
        with self.app.app_context():
            product = Product.query.filter_by(name='Running Shoes').first()
            price = product.price
            product_id = product.id
            start_credit = User.query.filter_by(username='buyer').first().store_credit

        self.add_to_cart(product_id)
        response = self.apply_coupon('SIGNUP30')
        self.assertIn(b'Coupon SIGNUP30 applied', response.data)
        response = self.place_order()
        self.assertIn(b'placed successfully', response.data)

        expected_total = round(price * 0.7, 2)
        with self.app.app_context():
            order = Order.query.filter_by(coupon_code='SIGNUP30').first()
            self.assertIsNotNone(order)
            self.assertAlmostEqual(order.total_amount, expected_total, places=2)
            self.assertAlmostEqual(order.discount_amount, round(price * 0.3, 2), places=2)
            user = User.query.filter_by(username='buyer').first()
            self.assertAlmostEqual(user.store_credit, round(start_credit - expected_total, 2),
                                   places=2)
            self.assertIsNotNone(
                CouponRedemption.query.filter_by(order_id=order.id).first(),
                'the redemption must be recorded')

        # Second use is refused.
        self.add_to_cart(product_id)
        response = self.apply_coupon('SIGNUP30')
        self.assertIn(b'already used this coupon', response.data)

    def test_checkout_cannot_overspend_credit(self):
        self.register('poor')
        self.login('poor')
        with self.app.app_context():
            user = User.query.filter_by(username='poor').first()
            user.store_credit = 1.00
            db.session.commit()
            product_id = Product.query.first().id

        self.add_to_cart(product_id)
        response = self.place_order()
        self.assertIn(b'Insufficient store credit', response.data)
        with self.app.app_context():
            self.assertEqual(Order.query.count(), 0)
            self.assertEqual(User.query.filter_by(username='poor').first().store_credit, 1.00)


class PasswordPolicyTests(unittest.TestCase):
    def test_rejects_weak_passwords(self):
        for weak in ('short', 'aaaaaaaaaaaa', '123456789012', 'Password1234',
                     'qwerty123456'):
            self.assertTrue(password_problems(weak), 'should reject %r' % weak)

    def test_rejects_password_containing_username(self):
        self.assertTrue(password_problems('AliCetest-Pass-9', username='alicetest'))

    def test_accepts_strong_password(self):
        self.assertEqual(password_problems('Str0ng-Passw0rd-9x', username='bob'), [])


if __name__ == '__main__':
    unittest.main()
