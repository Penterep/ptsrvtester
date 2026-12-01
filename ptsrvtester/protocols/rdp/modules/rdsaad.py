"""RDS AAD Auth negotiation test adapter."""

__MODULELABEL__ = "RDS AAD Auth negotiation test"
__MODULECODE__ = "RDSAAD"
__ORDER__ = 126


def run(ctx) -> None:
    ctx.rdp_engine.run_module(__MODULECODE__, ctx)
