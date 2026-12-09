"""Runs when a username or password list is provided"""

__MODULELABEL__ = "Bruteforce"
__MODULECODE__ = "BRUTE"
__ORDER__ = 30
__RUN_IN_ALL__ = False

from ._common import get_output
from ptsrvtester.protocols._base import ModuleContext
from ..smb_utils.bruteforce import bruteforce


def run(ctx: ModuleContext) -> None:
    ctx.debug("Running test: " + __MODULECODE__)
    output = get_output(ctx)
    if output is None:
        return

    logins = bruteforce(ctx)
    if not logins:
        ctx.out("No valid combination found", "INFO", indent=4)
        return
    
    ctx.out(f"{len(logins)} valid combination{"s" if len(logins) > 1 else ""} found!", "INFO", indent=4)
    for login in logins:
        username, password = login
        ctx.out(f"u:'{username}' p: '{password}'", "INFO", indent=8)
