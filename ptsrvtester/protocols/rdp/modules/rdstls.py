"""RDSTLS negotiation test adapter."""

__MODULELABEL__ = "RDSTLS negotiation test"
__MODULECODE__ = "RDSTLS"
__ORDER__ = 123


def run(ctx) -> None:
    ctx.rdp_engine.run_module(__MODULECODE__, ctx)
