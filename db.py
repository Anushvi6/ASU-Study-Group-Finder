import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

load_dotenv(Path(__file__).with_name(".env"))

DATABASE_NAME = "asu_study_group_finder_phase03"


def connect_db(*, read_only=True):
    if os.getenv("PGDATABASE") != DATABASE_NAME:
        raise RuntimeError(f"Set PGDATABASE to {DATABASE_NAME}.")

    connection = psycopg.connect(dbname=DATABASE_NAME, connect_timeout=3)
    try:
        connection.read_only = read_only
        (actual_database,) = connection.execute("SELECT current_database()").fetchone()
        if actual_database != DATABASE_NAME:
            raise RuntimeError("Unexpected database. Connection refused.")
        return connection
    except BaseException:
        connection.close()
        raise
