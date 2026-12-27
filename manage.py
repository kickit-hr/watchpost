"""Watchpost user administration from the command line (recovery when nobody can sign in).

    docker compose exec web python manage.py create-admin <user name>
    docker compose exec web python manage.py reset-password <user name>
    docker compose exec web python manage.py unlock <user name>
    docker compose exec web python manage.py list-users

The password is asked for twice (not shown). The user must change it at the next login.
"""
import getpass
import sys

import auth
import tenants


def ask_password(username):
    while True:
        pw = getpass.getpass("New password: ")
        err = auth.password_problem(pw, username)
        if err:
            print(err)
            continue
        if getpass.getpass("Repeat the password: ") != pw:
            print("The passwords do not match.")
            continue
        return pw


def main(argv):
    if len(argv) < 2 or argv[1] not in ("create-admin", "reset-password", "unlock", "list-users"):
        print(__doc__)
        return 2
    cmd = argv[1]
    con = tenants.control()
    try:
        if cmd == "list-users":
            for r in con.execute("SELECT * FROM app_user ORDER BY username"):
                u = auth.user_public(con, r)
                grants = ", ".join(f"{g['client_id']}={g['role']}{'+pseudo' if g['pseudo'] else ''}" for g in u["grants"])
                flags = " ".join(x for x in ("admin" if u["is_admin"] else "", "" if u["active"] else "inactive",
                                             "locked" if u["locked"] else "", u["kind"] if u["kind"] != "internal" else "") if x)
                print(f"{u['username']:<30} {flags:<20} {grants}")
            return 0
        if len(argv) < 3:
            print(__doc__)
            return 2
        username = argv[2].strip().lower()
        if cmd == "create-admin":
            pw = ask_password(username)
            row, err = auth.create_user(con, username, pw, is_admin=True, must_change=True)
            if err:
                print(err)
                return 1
            tenants.audit(con, None, "admin created (command line)", username, "manage.py")
            con.commit()
            auth.drop_setup_token()
            print(f"Admin '{username}' created. The password must be changed at the first login.")
            return 0
        row = auth.get_user_by_name(con, username)
        if not row:
            print(f"User '{username}' does not exist.")
            return 1
        if cmd == "unlock":
            con.execute("UPDATE app_user SET failed_count=0, locked_until=NULL, active=1 WHERE id=?", (row["id"],))
            tenants.audit(con, None, "user unlocked (command line)", username, "manage.py")
            con.commit()
            print(f"'{username}' is unlocked and active.")
            return 0
        pw = ask_password(username)
        auth.set_password(con, row["id"], pw, must_change=True)
        con.execute("UPDATE app_user SET active=1 WHERE id=?", (row["id"],))
        tenants.audit(con, None, "password reset (command line)", username, "manage.py")
        con.commit()
        print(f"Password of '{username}' reset; all its sessions ended. It must be changed at the next login.")
        return 0
    finally:
        con.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
