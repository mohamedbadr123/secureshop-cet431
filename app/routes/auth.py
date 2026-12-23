from urllib.parse import urljoin, urlparse
from flask import Blueprint, render_template, redirect, url_for, flash, request, session
from flask_login import login_user, logout_user, login_required, current_user
from sqlalchemy.exc import IntegrityError

from app import db
from app.models import User
from app.forms import RegistrationForm, LoginForm
from app.security import (limit, client_ip, issue_signup_coupon,
                          issue_first_login_coupon, revoke_session_token,
                          start_session_token, SIGNUP_COUPON, FIRST_LOGIN_COUPON)

bp = Blueprint('auth', __name__)

# Throttling windows. Two buckets, and they do different jobs.
#
# LOGIN_LIMIT_PER_USER is the brute-force control: five attempts on one account
# from one address, then 429 for the rest of the window, including for the right
# password. That is what audit/attacks/lab3_brute_force.py measures.
#
# LOGIN_LIMIT_PER_IP and REGISTER_LIMIT_PER_IP are the coarser guard against one
# address spraying many accounts. They are sized so that a full run of the 20
# attack scripts against a running instance does not trip them: each script
# registers its own short-lived accounts, so a run costs about 30 registrations
# and 40 sign-ins from 127.0.0.1. Lower them if this app is ever exposed to a
# network where that guard matters more than a demonstration run.
LOGIN_LIMIT_PER_IP = 60          # attempts from one address, any account
LOGIN_LIMIT_WINDOW = 15 * 60
LOGIN_LIMIT_PER_USER = 5         # attempts on one account: the brute-force control
REGISTER_LIMIT_PER_IP = 40
REGISTER_LIMIT_WINDOW = 60 * 60


@bp.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('shop.index'))

    form = RegistrationForm()
    if form.validate_on_submit():
        if not limit('register', REGISTER_LIMIT_PER_IP, REGISTER_LIMIT_WINDOW):
            flash('Too many accounts created from this address. Try again later.', 'danger')
            return render_template('auth/register.html', form=form, title='Register'), 429

        user = User(
            username=form.username.data.strip().lower(),
            email=form.email.data.strip().lower(),
            full_name=form.full_name.data or form.username.data,
            is_confirmed=True,          # For Phase 1 we auto-confirm
            store_credit=1000.00
        )
        user.set_password(form.password.data)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            # Two people can submit the same username at the same instant: the
            # check in the form looks first, but only the unique constraint is
            # atomic. The loser of that race gets the same message as any other
            # collision instead of a 500 (found by firing four simultaneous
            # registrations of one username: 200, 500, 500, 500).
            db.session.rollback()
            flash('That username or email is already registered. Try another.', 'danger')
            return redirect(url_for('auth.register'))

        # Phase 2: every new account is issued SIGNUP30 exactly once.
        granted = issue_signup_coupon(user)
        flash('Registration successful! You can now log in.', 'success')
        if granted:
            flash('Welcome coupon %s (%d%% off) is now in your account.'
                  % (SIGNUP_COUPON, granted.coupon.discount_percent), 'info')
        return redirect(url_for('auth.login'))

    return render_template('auth/register.html', form=form, title='Register')


@bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('shop.index'))

    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip().lower()

        # The per-account bucket is keyed on username *and* address, so one
        # address cannot lock a real customer out of their own account.
        per_user_key = '%s|%s' % (username, client_ip())
        if (not limit('login_ip', LOGIN_LIMIT_PER_IP, LOGIN_LIMIT_WINDOW) or
                not limit('login_user', LOGIN_LIMIT_PER_USER, LOGIN_LIMIT_WINDOW,
                          key=per_user_key)):
            flash('Too many sign-in attempts. Wait a few minutes and try again.', 'danger')
            return render_template('auth/login.html', form=form, title='Login'), 429

        user = User.query.filter_by(username=username).first()
        if user is None or not user.check_password(form.password.data):
            flash('Invalid username or password.', 'danger')
            return redirect(url_for('auth.login'))

        if not user.is_confirmed:
            flash('Please confirm your account first.', 'warning')
            return redirect(url_for('auth.login'))

        # "Remember me" is deliberately not offered: a remember cookie is a
        # second credential that outlives the session, and logout could not
        # revoke it. The session itself is now backed by a server-side row
        # (app/models.py:SessionToken), which is what logout revokes.
        login_user(user, remember=False)
        start_session_token(user)
        flash(f'Welcome back, {user.username}!', 'success')

        # Phase 2: WELCOME10 is issued on the first sign-in only. The grant
        # row is unique per (user, coupon, reason), so logging out and back in
        # cannot mint another one.
        granted = issue_first_login_coupon(user)
        if granted:
            flash('Your %s coupon (%d%% off) has been added to your account.'
                  % (FIRST_LOGIN_COUPON, granted.coupon.discount_percent), 'info')

        # Restrict redirects to this host. A leading // is network-path syntax,
        # so checking only startswith('/') would allow an external redirect.
        # With no ?next= the target is the store front: redirecting to '' used
        # to send an empty Location header, which bounced the user straight
        # back to the login page.
        next_page = request.args.get('next', '')
        if next_page:
            target = urlparse(urljoin(request.host_url, next_page))
            if target.scheme not in {'http', 'https'} or target.netloc != request.host:
                next_page = url_for('shop.index')
        else:
            next_page = url_for('shop.index')
        return redirect(next_page)

    return render_template('auth/login.html', form=form, title='Login')


@bp.route('/logout', methods=['POST'])
@login_required
def logout():
    # Revoke the server-side row first: that is what stops a copy of the
    # cookie taken before this point from opening the account again.
    revoke_session_token()
    logout_user()
    # Drop the rest of the session too, so a coupon left in the session does
    # not follow the next person who uses this browser.
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('shop.index'))
