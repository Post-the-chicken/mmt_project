import os, sys
import pytest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))

@pytest.fixture(autouse=True)
def _reset_rate_limit():
    import security
    security._rate_store.clear()
