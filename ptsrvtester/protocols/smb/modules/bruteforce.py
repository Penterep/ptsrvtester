"""Runs when a username or password list is provided"""

__MODULELABEL__ = "Bruteforce"
__MODULECODE__ = "BRUTE"
__ORDER__ = 1
__RUN_IN_ALL__ = False

from ._common import get_output
from ptsrvtester.protocols._base import ModuleContext


def run(ctx: ModuleContext) -> None:
    ctx.debug("Running test: " + __MODULECODE__)
    output = get_output(ctx)
    if output is None:
        return

    
