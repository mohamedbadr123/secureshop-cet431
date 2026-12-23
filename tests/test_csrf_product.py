import re
import unittest

from config import Config
from app import create_app
from app import db
from app.models import User


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = 'test-secret-key-for-csrf-regression-tests'
    SQLALCHEMY_DATABASE_URI = 'sqlite://'
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = None


class ProductCsrfRegressionTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(TestConfig)
        with self.app.app_context():
            alice = User(username='alice', email='alice@example.test',
                         full_name='Test Alice', is_confirmed=True, store_credit=1000)
            alice.set_password('Alice-test-password-123')
            db.session.add(alice)
            db.session.commit()
        self.client = self.app.test_client()

    @staticmethod
    def csrf_token(response):
        match = re.search(
            rb'name="csrf_token"[^>]*value="([^"]+)"', response.data
        )
        if not match:
            raise AssertionError('The rendered page did not include a CSRF token.')
        return match.group(1).decode()

    def login_as_alice(self):
        response = self.client.get('/auth/login')
        token = self.csrf_token(response)
        return self.client.post(
            '/auth/login',
            data={
                'username': 'alice',
                'password': 'Alice-test-password-123',
                'csrf_token': token,
            },
            follow_redirects=True,
        )

    def test_login_product_detail_and_add_to_cart(self):
        login_response = self.login_as_alice()
        self.assertEqual(login_response.status_code, 200)

        product_response = self.client.get('/product/7')
        self.assertEqual(product_response.status_code, 200)
        self.assertIn(b'Bluetooth Speaker', product_response.data)
        token = self.csrf_token(product_response)

        add_response = self.client.post(
            '/cart/add/7',
            data={'quantity': '1', 'csrf_token': token},
            follow_redirects=True,
        )
        self.assertEqual(add_response.status_code, 200)
        self.assertIn(b'Bluetooth Speaker', add_response.data)

        rejected_response = self.client.post('/cart/add/7', data={'quantity': '1'})
        self.assertEqual(rejected_response.status_code, 400)

    def test_session_cookie_security_attributes(self):
        response = self.client.get('/auth/login')
        cookie = next(
            value for value in response.headers.getlist('Set-Cookie')
            if value.startswith('session=')
        )
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Lax', cookie)

        self.app.config['SESSION_COOKIE_SECURE'] = True
        secure_response = self.app.test_client().get('/auth/login')
        secure_cookie = next(
            value for value in secure_response.headers.getlist('Set-Cookie')
            if value.startswith('session=')
        )
        self.assertIn('Secure', secure_cookie)

    def test_logout_requires_csrf_protected_post(self):
        self.login_as_alice()
        self.assertEqual(self.client.get('/auth/logout').status_code, 405)

        page = self.client.get('/product/7')
        token = self.csrf_token(page)
        logout_response = self.client.post(
            '/auth/logout', data={'csrf_token': token}, follow_redirects=True
        )
        self.assertEqual(logout_response.status_code, 200)
        self.assertIn(b'Login', logout_response.data)


if __name__ == '__main__':
    unittest.main()
