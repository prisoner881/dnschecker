import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

# The fake DNS universe lives under the special-use TLD .test; treat it as
# an ordinary TLD in tests.
from dnschecker.lookups import RESERVED_TLDS  # noqa: E402

RESERVED_TLDS.discard("test")

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _no_shared_cache_discovery(monkeypatch):
    """Tests never find the sourcecache that may be running on this machine."""
    monkeypatch.setenv("DNSCHECKER_SOURCE_CACHE", "off")
    monkeypatch.delenv("DNSCHECKER_FRESH", raising=False)
