# app\db\base.py
# creates the common parent class that all SQLAlchemy database models will inherit from

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass