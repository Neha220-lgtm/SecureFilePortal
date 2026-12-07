from models.activity_model import Activity
from extensions import db


class ActivityService:

    @staticmethod
    def log(user_id, action, description):

        activity = Activity(

            user_id=user_id,

            action=action,

            description=description

        )

        db.session.add(activity)

        db.session.commit()