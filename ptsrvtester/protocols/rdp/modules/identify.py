"""RDP service identification adapter."""

__MODULELABEL__ = "RDP service identification"
__MODULECODE__ = "IDENTIFY"
__ORDER__ = 5


def run(ctx) -> None:
    ctx.rdp_engine.run_module(__MODULECODE__, ctx)
