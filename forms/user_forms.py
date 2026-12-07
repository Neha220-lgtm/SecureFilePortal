from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired


# -----------------------------
# Safe Account Linking Form
# -----------------------------
class LinkAccountForm(FlaskForm):
    password = PasswordField(
        "Current Account Password",
        validators=[
            DataRequired(message="Please enter your existing password to authorize linking.")
        ]
    )

    submit = SubmitField("Confirm & Link Google Account")


# -----------------------------
# Administrator Login Form (non-public route)
# -----------------------------
class AdminLoginForm(FlaskForm):
    username = StringField(
        "Admin Username or Email",
        validators=[
            DataRequired(message="Username or email is required.")
        ]
    )

    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required.")
        ]
    )

    submit = SubmitField("Sign In as Admin")
