import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

# The fake DNS universe lives under the special-use TLD .test; treat it as
# an ordinary TLD in tests.
from dnschecker.lookups import RESERVED_TLDS  # noqa: E402

RESERVED_TLDS.discard("test")
