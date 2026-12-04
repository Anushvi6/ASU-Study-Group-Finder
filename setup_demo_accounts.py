from getpass import getpass

import bcrypt

from db import connect_db

DEMO_ACCOUNTS = (
    (1, "Avery Chen", "cse412.demo.student01@asu.edu"),
    (5, "Sam Rivera", "cse412.demo.student05@asu.edu"),
)


def setup_demo_accounts(password):
    if not 1 <= len(password) <= 72:
        raise ValueError("Use a password between 1 and 72 UTF-8 bytes.")

    with connect_db(read_only=False) as connection:
        for student_id, name, email in DEMO_ACCOUNTS:
            hashed = bcrypt.hashpw(password, bcrypt.gensalt(rounds=12))
            row = connection.execute(
                """
                UPDATE public.students
                SET password = %s
                WHERE student_id = %s AND name = %s AND email = %s
                RETURNING password
                """,
                (hashed.decode("ascii"), student_id, name, email),
            ).fetchone()
            if row is None or not bcrypt.checkpw(password, row[0].encode("ascii")):
                raise RuntimeError(f"Demo account verification failed for student {student_id}.")


if __name__ == "__main__":
    password = getpass("Demo password: ")
    if password != getpass("Confirm demo password: "):
        raise SystemExit("Passwords did not match.")
    setup_demo_accounts(password.encode("utf-8"))
    for _, name, email in DEMO_ACCOUNTS:
        print(f"Verified and saved {name} ({email}).")
