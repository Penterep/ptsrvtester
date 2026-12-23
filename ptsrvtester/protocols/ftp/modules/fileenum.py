"""FILEENUM — File and directory enumeration."""
__MODULELABEL__ = ""  # each directory prints its own "File enumeration in …" heading
__MODULECODE__ = "FILEENUM"
__ORDER__ = 80

from ..utils.helpers import Creds, brute_passwords, check_if_brute, one_cli_user
from ._common import eng, ensure_creds, load_paths_wordlist


def _direct_account(ctx) -> Creds | None:
    """One -u and one -p. The enumeration session itself performs the login."""
    if getattr(ctx.args, "users", None) or getattr(ctx.args, "passwords", None):
        return None
    user = one_cli_user(getattr(ctx.args, "user", None))
    if not user:
        return None
    passwords = brute_passwords(getattr(ctx.args, "password", None), None)
    if len(passwords) != 1:
        return None
    return Creds(user, passwords[0])


def run(ctx):
    e = eng(ctx)
    e.args.enum_paths = True
    want_anon = bool(getattr(ctx.args, "anonymous", False))
    want_user = check_if_brute(ctx.args)
    direct = _direct_account(ctx) if want_user and not e.results.creds else None
    if direct is not None:
        e._fileenum_direct = (direct,)
    elif not (want_anon and not want_user and e.results.anonymous is None):
        ensure_creds(ctx)
    accounts = e._fileenum_accounts()
    if not accounts:
        e.results.path_enum_error = e._missing_login_line()
        e._stream_path_enum_result()
        return
    try:
        names = load_paths_wordlist(ctx.args)
    except Exception as ex:
        e.results.path_enum_error = str(ex)
        ctx.out(f"File enumeration failed: {ex}", "ERROR", indent=0)
        return
    raw_depth = getattr(ctx.args, "enum_depth", None)
    depth = 5 if raw_depth is None else int(raw_depth)
    found: list = []
    e._fileenum_payloads = 0
    e._fileenum_ran_users = []
    e._fileenum_hit_users = []
    try:
        for index, creds in enumerate(accounts):
            if index and not e.use_json:
                print()
            if not e.use_json:
                if creds.user.lower() == "anonymous":
                    who = "Anonymous access (user: anonymous)"
                else:
                    who = f"Authorized access (user: {creds.user})"
                e._tprint(who, "TITLE", indent=0)
            e._enumpath_streamed = False
            e._fileenum_ran_users.append(creds.user)
            rows = e.path_enumeration(creds, names, depth)
            found.extend(rows)
            if any(getattr(row, "exists", False) for row in rows):
                e._fileenum_hit_users.append(creds.user)
            if not e.use_json and not e._enumpath_streamed:
                e._tprint("No files or directories found", "NOTVULN", indent=8)
                e._enumpath_streamed = True
        e.results.path_enum = found
    except Exception as ex:
        e.results.path_enum_error = str(ex)
        e._fileenum_write_log(found, words=len(names))
        ctx.out(f"File enumeration failed: {ex}", "ERROR", indent=0)
        return
    e._fileenum_write_log(found, words=len(names))
    e._stream_path_enum_result()
