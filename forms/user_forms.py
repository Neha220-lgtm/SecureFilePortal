from flask_wtf import FlaskForm
from wtforms import PasswordField, SubmitField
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
