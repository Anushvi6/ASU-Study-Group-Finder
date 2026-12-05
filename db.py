import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv

load_dotenv(Path(__file__).with_name(".env"))

ALLOWED_DATABASE_NAMES = {
    "asu_study_group_finder_phase03",
    "asu_study_group_finder_phase03_test",
}


def connect_db(*, read_only=True):
    database_name = os.getenv("PGDATABASE")
    if database_name not in ALLOWED_DATABASE_NAMES:
        allowed_names = " or ".join(sorted(ALLOWED_DATABASE_NAMES))
        raise RuntimeError(f"Set PGDATABASE to {allowed_names}.")

    connection = psycopg.connect(dbname=database_name, connect_timeout=3)
    try:
        connection.read_only = read_only
        (actual_database,) = connection.execute("SELECT current_database()").fetchone()
        if actual_database != database_name:
            raise RuntimeError("Unexpected database. Connection refused.")
        return connection
    except BaseException:
        connection.close()
        raise
