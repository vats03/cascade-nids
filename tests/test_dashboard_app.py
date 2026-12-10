"""Render the whole Streamlit app headless (Streamlit's AppTest) and assert it runs with no
exception and shows the key panels. Skipped where streamlit/plotly are not installed (they
live in dashboard/requirements.txt, not the core deps)."""
from pathlib import Path

import pytest


def test_app_runs_without_exception():
    pytest.importorskip("streamlit")
    pytest.importorskip("plotly")
    from streamlit.testing.v1 import AppTest

    app = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    at = AppTest.from_file(str(app))
    at.run(timeout=60)

    assert not at.exception, f"app raised: {at.exception}"
    labels = {m.label for m in at.metric}
    assert {"Threats flagged", "Escalated to LLM", "Gate latency p50 (ms)"} <= labels
    assert len(at.dataframe) >= 1            # the alert feed rendered
