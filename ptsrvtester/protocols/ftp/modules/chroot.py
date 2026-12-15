"""CHROOT — Chroot / isolation."""
__MODULELABEL__ = "Chroot / isolation"
__MODULECODE__ = "CHROOT"
__ORDER__ = 180

from ..utils.helpers import Creds, brute_passwords, one_cli_user
from ._common import eng, ensure_creds


def _login(ctx) -> Creds | None:
    """Login for the audit. A given -u/-p is not a discovered weak password.

    -U/--users lists target directories, so it does not count as a login wordlist.
    """
    e = eng(ctx)
    if getattr(e, "_auth_probe_runs", None):
        return ensure_creds(ctx, brute_users_wordlist=False)
    if not getattr(ctx.args, "anonymous", False) and not getattr(ctx.args, "passwords", None):
        user = one_cli_user(getattr(ctx.args, "user", None))
        passwords = brute_passwords(getattr(ctx.args, "password", None), None)
        if user and len(passwords) == 1:
            return Creds(user, passwords[0])
    kept = e.results.creds
    creds = ensure_creds(ctx, brute_users_wordlist=False)
    e.results.creds = kept
    return creds


def run(ctx):
    e = eng(ctx)
    e.args.chroot_audit = True
    creds = _login(ctx)
    if creds is None:
        e.results.chroot_audit_error = (
            e._missing_login_line()
        )
        e._stream_chroot_audit_result()
        return
    try:
        e.results.chroot_audit = e.test_chroot_audit(creds)
    except Exception as ex:
        e.results.chroot_audit_error = str(ex)
        ctx.out(f"CHROOT failed: {ex}", "ERROR", indent=4)
        return
    e._stream_chroot_audit_result()
