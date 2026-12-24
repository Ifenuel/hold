import os
import sys
from pathlib import Path

os.environ.setdefault("HOLD_DATA_DIR", "/tmp/hold-data")
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hold.web import create_app  # noqa: E402
from hold import schemafix  # noqa: E402

app = create_app()
schemafix.ensure_schema()
