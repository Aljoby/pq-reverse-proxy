"""R2: /api/metrics summary counts resumed sessions and enforcement levels."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pqproxy.logs import summarise  # noqa: E402


def test_summarise_counts_resumed_and_levels():
    recs = [{"pqc_status": "full_pqc", "group": "X25519MLKEM768", "resumed": True, "enforcement_level": "in-handshake"},
            {"pqc_status": "degraded", "group": "x25519", "resumed": False, "enforcement_level": "in-handshake"},
            {"pqc_status": "rejected", "group": None, "enforcement_level": "post-handshake"}]
    m = summarise(recs)
    assert m["resumed"] == 1
    assert m["by_enforcement_level"] == {"in-handshake": 2, "post-handshake": 1}
    assert m["full_pqc_share"] == round(1 / 3, 4)
