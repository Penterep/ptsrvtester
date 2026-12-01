"""Early User Authorization negotiation test adapter."""

__MODULELABEL__ = "Early User Authorization negotiation test"
__MODULECODE__ = "EARLY"
__ORDER__ = 35


def run(ctx) -> None:
    ctx.rdp_engine.run_module(__MODULECODE__, ctx)
