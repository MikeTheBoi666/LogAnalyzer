import sys
import types
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parents[1]
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

import app as _app_pkg

if "backend" not in sys.modules:
    _backend_pkg = types.ModuleType("backend")
    _backend_pkg.__path__ = [str(APP_ROOT)]
    _backend_pkg.app = _app_pkg
    sys.modules["backend"] = _backend_pkg
    sys.modules["backend.app"] = _app_pkg
else:
    sys.modules["backend"].__path__ = [str(APP_ROOT)]

try:
    import validation as _val_pkg
    sys.modules["backend"].validation = _val_pkg
    sys.modules["backend.validation"] = _val_pkg
except ImportError:
    pass

try:
    import training as _train_pkg
    sys.modules["backend"].training = _train_pkg
    sys.modules["backend.training"] = _train_pkg
except ImportError:
    pass