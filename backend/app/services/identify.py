"""Registers the built-in IDENTIFY engines. Later engines (Nuclei) register the same way and need no other change."""
from app.services import engines


def register_builtin() -> None:
    from app.services.engine_config import ConfigurationEngine
    from app.services.engine_eol import LifecycleEngine
    from app.services.engine_nuclei import NucleiEngine
    from app.services.engine_vulns import VulnerabilityEngine
    from app.services.engine_wordpress import WordPressEngine
    from app.services.engine_zap_baseline import ZapBaselineEngine
    have = {e.name for e in engines.registered()}
    for engine in (ConfigurationEngine(), VulnerabilityEngine(), LifecycleEngine(), WordPressEngine(), NucleiEngine(), ZapBaselineEngine()):
        if engine.name not in have:
            engines.register(engine)
