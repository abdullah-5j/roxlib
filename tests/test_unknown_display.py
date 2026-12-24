"""Regression: an 'unknown' forecast must not render as a completed INFO 0/100."""

from roxlib import forecast
from roxlib.ledger import forecast_to_html, forecast_to_markdown


def test_unknown_not_shown_as_info_zero():
    fc = forecast(command="frobnicate the gadget")
    assert fc.unknown is True and fc.score == 0
    md = forecast_to_markdown(fc)
    assert "UNKNOWN" in md
    assert "INFO (0/100)" not in md and "unavailable" in md
    html = forecast_to_html(fc)
    assert "UNKNOWN" in html and "0/100" not in html


def test_known_zero_score_is_distinct_from_unknown():
    fc = forecast("T1016")  # a real, quiet technique: a genuine INFO 0/100, not unknown
    assert fc.unknown is False
    md = forecast_to_markdown(fc)
    assert "INFO (0/100)" in md and "UNKNOWN" not in md
