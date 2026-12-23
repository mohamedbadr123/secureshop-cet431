from urllib.parse import urlsplit

from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, BooleanField, TextAreaField, FloatField, IntegerField, SelectField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError, NumberRange, Optional, URL
from app.models import User
from app.security import password_problems

# One message for "username taken" and "email taken". Two different messages
# let anyone test whether an address or username is registered.
ACCOUNT_TAKEN_MESSAGE = 'That username or email is already registered. Try another.'


class HttpUrl:
    """URL validator that really does restrict the scheme.

    WTForms 3.1's URL validator takes no `schemes` argument (passing one is a
    TypeError at import time), so the scheme check is done here and the stock
    validator still handles the host/TLD shape.
    """

    def __init__(self, message=None):
        self.message = message or 'Enter a full http:// or https:// URL.'

    def __call__(self, form, field):
        value = (field.data or '').strip()
        if not value:
            return
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {'http', 'https'} or not parsed.netloc:
            raise ValidationError(self.message)
        if parsed.username or parsed.password:
            raise ValidationError(self.message)
        URL(require_tld=True)(form, field)


class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(), Length(min=3, max=64),
    ])
    email = StringField('Email', filters=[lambda value: value.strip().lower() if value else value], validators=[
        DataRequired(), Email(), Length(max=120)
    ])
    full_name = StringField('Full Name', validators=[
        Optional(), Length(max=120)
    ])
    password = PasswordField('Password', validators=[
        DataRequired(), Length(min=12, max=128, message='Password must be between 12 and 128 characters')
    ])
    password2 = PasswordField('Confirm Password', validators=[
        DataRequired(), EqualTo('password', message='Passwords must match')
    ])
    submit = SubmitField('Register')

    def validate_username(self, username):
        username.data = username.data.strip().lower()
        if not username.data.replace('_', '').replace('-', '').isalnum():
            raise ValidationError('Use only letters, numbers, underscores, and hyphens.')
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError(ACCOUNT_TAKEN_MESSAGE)

    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError(ACCOUNT_TAKEN_MESSAGE)

    def validate_password(self, password):
        # Cross-field checks (username/email are already normalised here).
        problems = password_problems(password.data,
                                     username=self.username.data,
                                     email=self.email.data)
        if problems:
            raise ValidationError(' '.join(problems))


class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    # No "remember me": a remember cookie is a credential that survives the
    # session, and logout cannot revoke a copy of it. The session cookie
    # itself is backed by a revocable row (app/models.py:SessionToken).
    submit = SubmitField('Login')


class ProfileForm(FlaskForm):
    full_name = StringField('Full Name', validators=[Optional(), Length(max=120)])
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    # Only needed when the email address changes; checked in the route.
    current_password = PasswordField('Current Password', validators=[Optional()])
    submit = SubmitField('Update Profile')


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField('Current Password', validators=[DataRequired()])
    password = PasswordField('New Password', validators=[
        DataRequired(), Length(min=12, max=128, message='Password must be between 12 and 128 characters')
    ])
    password2 = PasswordField('Confirm New Password', validators=[
        DataRequired(), EqualTo('password', message='Passwords must match')
    ])
    submit = SubmitField('Change Password')

    def validate_password(self, password):
        problems = password_problems(password.data)
        if problems:
            raise ValidationError(' '.join(problems))


class ProductForm(FlaskForm):
    name = StringField('Product Name', validators=[DataRequired(), Length(max=120)])
    description = TextAreaField('Description', validators=[Optional()])
    price = FloatField('Price', validators=[DataRequired(), NumberRange(min=0.01)])
    stock = IntegerField('Stock', validators=[DataRequired(), NumberRange(min=0)])
    category = StringField('Category', validators=[Optional(), Length(max=64)])
    image_url = StringField('Image URL', validators=[Optional(), HttpUrl(), Length(max=256)])
    is_active = BooleanField('Active', default=True)
    submit = SubmitField('Save Product')


class SearchForm(FlaskForm):
    q = StringField('Search', validators=[Optional(), Length(max=100)])
    category = SelectField('Category', choices=[], validators=[Optional()])
    submit = SubmitField('Search')


class CouponForm(FlaskForm):
    code = StringField('Coupon Code', validators=[DataRequired(), Length(min=3, max=32)])
    # 50 is the hard ceiling calculate_discount enforces, so the form no
    # longer lets an admin configure a percentage that would be silently cut.
    discount_percent = IntegerField('Discount %', validators=[DataRequired(), NumberRange(min=1, max=50)])
    is_public = BooleanField('Public code (any signed-in customer can use it)',
                             default=True)
    is_active = BooleanField('Active', default=True)
    submit = SubmitField('Save Coupon')


class NewsletterForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    submit = SubmitField('Subscribe')
