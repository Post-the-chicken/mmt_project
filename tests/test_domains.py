import os, re
from dns_proxy import SafeDNSResolver
from seed import BLOCK
from main import FILTER_GROUPS

def test_block_rate_and_false_positives():
    with open(os.path.join(os.path.dirname(__file__), "..", "docs", "TEST_DOMAINS.md"), encoding="utf-8") as f:
        parts = re.split(r"^## ", f.read(), flags=re.M)[1:]
    sets = {int(p.split(".")[0]): re.findall(r"`([^`]+)`", p) for p in parts}
    r = SafeDNSResolver([d for g in BLOCK for d in FILTER_GROUPS[g]])
    should_block = sets[3] + sets[4] + sets[5] + sets[6]
    assert sum(r.is_blocked(d)[0] for d in should_block) / len(should_block) >= 0.95
    assert len(sets[1]) == 20 and not [d for d in sets[1] if r.is_blocked(d)[0]]
