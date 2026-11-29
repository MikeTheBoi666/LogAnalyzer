"""Package principale backend: espone l'alias 'backend.app' verso 'app' dentro Docker."""
import sys
import types

if "backend" not in sys.modules:
    _backend_pkg = types.ModuleType("backend")
    _backend_pkg.__path__ = []
    _backend_pkg.app = sys.modules[__name__]
    sys.modules["backend"] = _backend_pkg
    sys.modules["backend.app"] = sys.modules[__name__]