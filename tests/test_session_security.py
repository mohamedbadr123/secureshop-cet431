"""The two findings that used to be open: a session that survives logout, and
a Server header that names the framework's version."""

import re
import unittest

from config import Config
from app import create_app, db
from app.models import SessionToken, User
from app.security import limiter


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = 'test-secret-key-session'
    SQLALCHEMY_DATABASE_URI = 'sqlite://'
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = None


PASSWORD = 'Str0ng-Passw0rd-9x'


class SessionSecurityTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(TestConfig)
        self.client = self.app.test_client()
        limiter.clear()
        self.register('dana')
        self.login('dana')

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def csrf_token(response):
        match = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', response.data)
        if not match:
            raise AssertionError('The rendered page did not include a CSRF token.')
        return match.group(1).decode()

    def register(self, username):
        token = self.csrf_token(self.client.get('/auth/register'))
        return self.client.post('/auth/register', data={
            'csrf_token': token, 'username': username,
            'email': '%s@gmail.com' % username, 'full_name': username,
            'password': PASSWORD, 'password2': PASSWORD,
        }, follow_redirects=True)

    def login(self, username, password=PASSWORD, client=None):
        client = client or self.client
        token = self.csrf_token(client.get('/auth/login'))
        return client.post('/auth/login', data={
            'csrf_token': token, 'username': username, 'password': password,
        }, follow_redirects=True)

    def logout(self):
        token = self.csrf_token(self.client.get('/'))
        return self.client.post('/auth/logout', data={'csrf_token': token},
                                follow_redirects=True)

    def stolen_cookie(self):
        cookie = self.client.get_cookie('session')
        self.assertIsNotNone(cookie)
        return cookie.value

    def replay(self, cookie_value):
        client = self.app.test_client()
        client.set_cookie('session', cookie_value)
        return client

    # -- the session after logout ---------------------------------------
    def test_a_signed_in_session_opens_the_account(self):
        self.assertEqual(self.client.get('/account/').status_code, 200)

    def test_a_copied_cookie_stops_working_after_logout(self):
        stolen = self.stolen_cookie()
        self.logout()

        response = self.replay(stolen).get('/account/', follow_redirects=False)

        self.assertEqual(response.status_code, 302,
                         'a cookie copied before logout still opened the account')
        self.assertIn('/auth/login', response.headers.get('Location', ''))
        with self.app.app_context():
            row = SessionToken.query.first()
            self.assertIsNotNone(row)
            self.assertIsNotNone(row.revoked_at, 'logout did not revoke the row')

    def test_a_cookie_without_its_row_is_refused(self):
        stolen = self.stolen_cookie()
        with self.app.app_context():
            SessionToken.query.delete()
            db.session.commit()

        response = self.replay(stolen).get('/account/', follow_redirects=False)

        self.assertEqual(response.status_code, 302)
        self.assertIn('/auth/login', response.headers.get('Location', ''))

    def test_the_cookie_from_one_browser_does_not_survive_another_sign_in(self):
        old = self.stolen_cookie()
        self.logout()
        self.login('dana')

        self.assertEqual(self.replay(old).get('/account/', follow_redirects=False)
                         .status_code, 302)
        self.assertEqual(self.client.get('/account/').status_code, 200)

    def test_signing_in_again_works_and_records_one_live_row(self):
        self.logout()
        self.login('dana')
        self.assertEqual(self.client.get('/account/').status_code, 200)
        with self.app.app_context():
            live = [row for row in SessionToken.query.all() if row.revoked_at is None]
            self.assertEqual(len(live), 1, 'more than one live row for one session')

    # -- the Server header ----------------------------------------------
    def test_the_dev_server_announces_no_version(self):
        """run.py hands Werkzeug a handler that sends a bare product name."""
        from server import SecureShopRequestHandler

        handler = SecureShopRequestHandler.__new__(SecureShopRequestHandler)
        banner = handler.version_string()
        self.assertEqual(banner, 'SecureShop')
        for word in ('Werkzeug', 'Python', 'Flask'):
            self.assertNotIn(word, banner)

    # -- the removed remember-me cookie ---------------------------------
    def test_the_login_form_no_longer_offers_remember_me(self):
        anonymous = self.app.test_client()
        page = anonymous.get('/auth/login')
        self.assertNotIn(b'Remember Me', page.data)


class RegistrationRaceTests(unittest.TestCase):
    """The unique constraint, not the form check, decides a simultaneous collision."""

    def setUp(self):
        self.app = create_app(TestConfig)
        self.client = self.app.test_client()
        limiter.clear()

    @staticmethod
    def csrf_token(response):
        match = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', response.data)
        return match.group(1).decode()

    def post_registration(self, username):
        token = self.csrf_token(self.client.get('/auth/register'))
        return self.client.post('/auth/register', data={
            'csrf_token': token, 'username': username, 'email': '%s@gmail.com' % username,
            'full_name': username, 'password': PASSWORD, 'password2': PASSWORD,
        }, follow_redirects=True)

    def test_a_lost_registration_race_answers_like_any_other_collision(self):
        from sqlalchemy.exc import IntegrityError
        from unittest import mock

        self.assertEqual(self.post_registration('first').status_code, 200)

        real_commit = db.session.commit
        calls = {'n': 0}

        def commit_then_lose_the_race():
            calls['n'] += 1
            if calls['n'] == 1:
                # exactly what the unique index does when another request wins
                raise IntegrityError('INSERT INTO users', {}, Exception('UNIQUE constraint failed'))
            return real_commit()

        with mock.patch.object(db.session, 'commit', side_effect=commit_then_lose_the_race):
            response = self.post_registration('second')

        self.assertEqual(response.status_code, 200)
        self.assertIn(b'already registered', response.data)
        self.assertNotIn(b'Something went wrong', response.data)
        with self.app.app_context():
            self.assertEqual(User.query.filter_by(username='second').count(), 0)
