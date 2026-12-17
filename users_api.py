"""Console users: list, create, change, delete (Settings > Users).

An admin manages every user. A user with "full" on a client manages the users of that client: only users whose
grants are all on clients where the caller has "full", never admins, never themselves (own password: Change password).
"""
import auth
import tenants


def _manageable(me, row, con):
    """Can `me` change this user? (admin: anyone; full: non-admin users whose grants are all on my full clients)"""
    if me.is_admin:
        return True
    if row["is_admin"] or row["id"] == me.id:
        return False
    mine = me.clients("full") or set()
    theirs = set(auth.grants_of(con, row["id"]))
    return bool(theirs) and theirs <= mine


def list_users(h, con):
    me = h.user
    rows = con.execute("SELECT * FROM app_user ORDER BY username").fetchall()
    if me.is_admin:
        out = [dict(auth.user_public(con, r), sessions=auth.session_count(con, r["id"]), manageable=True) for r in rows]
    else:
        mine = me.clients("full") or set()
        if not mine:
            return None
        out = []
        for r in rows:
            g = set(auth.grants_of(con, r["id"]))
            if r["is_admin"] or not (g & mine):
                continue
            out.append(dict(auth.user_public(con, r, only_clients=mine), sessions=auth.session_count(con, r["id"]),
                            manageable=_manageable(me, r, con)))
    clients = [{"id": c["id"], "name": c["name"]} for c in tenants.list_clients(con)
               if me.is_admin or c["id"] in (me.clients("full") or set())]
    return {"users": out, "clients": clients, "min_password": auth.MIN_PASSWORD, "me": me.id}


def _grants(data, con):
    out, seen = [], set()
    for g in data.get("grants") or []:
        cid = str((g or {}).get("client_id") or "").strip().lower()
        role = (g or {}).get("role")
        if not cid or cid in seen or role not in auth.ROLES:
            continue
        if not tenants.get_client(con, cid):
            return None, f"Client '{cid}' does not exist."
        seen.add(cid)
        out.append({"client_id": cid, "role": role, "pseudo": bool(g.get("pseudo")) and role == "read"})
    return out, None


def save(h, con, data):
    """Creates (no id) or changes a user. Returns (public_user, error, http_code)."""
    me = h.user
    grants, err = _grants(data, con)
    if err:
        return None, err, 400
    mine = None if me.is_admin else (me.clients("full") or set())
    if mine is not None:
        if not mine:
            return None, "Access denied.", 403
        if any(g["client_id"] not in mine for g in grants):
            return None, "You can only give permissions on clients where you have full access.", 403
        if data.get("is_admin"):
            return None, "Only an admin can create admins.", 403
    is_admin = bool(data.get("is_admin")) if me.is_admin else False
    kind = data.get("kind") if data.get("kind") in auth.KINDS else "internal"
    if kind == "external" and is_admin:
        return None, "An external user cannot be an admin.", 400
    pw = data.get("password") or ""
    uid = data.get("id")
    if not uid:
        if not is_admin and not grants:
            return None, "Give the user access to at least one client (or make them an admin).", 400
        row, err = auth.create_user(con, data.get("username"), pw, is_admin=is_admin, display_name=data.get("display_name") or "",
                                    email=data.get("email") or "", kind=kind, must_change=True)
        if err:
            return None, err, 400
        auth.set_grants(con, row["id"], grants)
        tenants.audit(con, _scope(grants), "user created", f"{row['username']}{' (admin)' if is_admin else ''}: {_gtext(grants)}", h.actor())
        con.commit()
        return auth.user_public(con, auth.get_user(con, row["id"])), None, 200
    row = auth.get_user(con, int(uid))
    if not row:
        return None, "User does not exist.", 404
    if not _manageable(me, row, con):
        return None, "You cannot change this user." if row["id"] != me.id else "Change your own password under your name (top right).", 403
    active = data.get("active", True) not in (False, 0, "0")
    if me.is_admin and row["id"] == me.id and (not is_admin or not active):
        return None, "You cannot remove your own admin access or deactivate yourself.", 400
    if row["is_admin"] and (not is_admin or not active) and auth.admins(con) <= 1:
        return None, "At least one active admin must stay.", 400
    if not is_admin and not grants:
        return None, "Give the user access to at least one client (or make them an admin).", 400
    if pw:
        err = auth.password_problem(pw, row["username"])
        if err:
            return None, err, 400
    con.execute("UPDATE app_user SET display_name=?, email=?, is_admin=?, active=?, kind=?, updated_at=strftime('%s','now') WHERE id=?",
                ((data.get("display_name") or "").strip()[:100], (data.get("email") or "").strip()[:200], int(is_admin),
                 int(active), kind, row["id"]))
    auth.set_grants(con, row["id"], grants, only_clients=mine)
    if pw:
        auth.set_password(con, row["id"], pw, must_change=True)
    if not active:
        auth.revoke_sessions(con, row["id"])
    if data.get("unlock"):
        con.execute("UPDATE app_user SET failed_count=0, locked_until=NULL WHERE id=?", (row["id"],))
    detail = f"{row['username']}{' (admin)' if is_admin else ''}{'' if active else ' (inactive)'}: {_gtext(grants)}"
    tenants.audit(con, _scope(grants), "user updated" + (" (new password)" if pw else ""), detail[:200], h.actor())
    con.commit()
    return auth.user_public(con, auth.get_user(con, row["id"])), None, 200


def delete(h, con, data):
    row = auth.get_user(con, int(data.get("id") or 0))
    if not row:
        return "User does not exist.", 404
    if row["id"] == h.user.id:
        return "You cannot delete yourself.", 400
    if not _manageable(h.user, row, con):
        return "You cannot delete this user.", 403
    if row["is_admin"] and auth.admins(con) <= 1:
        return "At least one active admin must stay.", 400
    con.execute("DELETE FROM user_session WHERE user_id=?", (row["id"],))
    con.execute("DELETE FROM user_grant WHERE user_id=?", (row["id"],))
    con.execute("DELETE FROM app_user WHERE id=?", (row["id"],))
    tenants.audit(con, None, "user deleted", row["username"], h.actor())
    con.commit()
    return None, 200


def revoke(h, con, data):
    row = auth.get_user(con, int(data.get("id") or 0))
    if not row:
        return "User does not exist.", 404
    if not _manageable(h.user, row, con):
        return "You cannot change this user.", 403
    auth.revoke_sessions(con, row["id"])
    tenants.audit(con, None, "user sessions ended", row["username"], h.actor())
    con.commit()
    return None, 200


def _scope(grants):
    """Audit entries about a user of one client belong to that client (its full users see them)."""
    return grants[0]["client_id"] if len(grants) == 1 else None


def _gtext(grants):
    return ", ".join(f"{g['client_id']}={g['role']}{'+pseudo' if g['pseudo'] else ''}" for g in grants) or "-"
