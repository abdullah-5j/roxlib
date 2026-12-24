import json

from veroxlib import forecast
from veroxlib.ledger import forecast_to_html, forecast_to_markdown, navigator_layer


def test_markdown_has_sections():
    md = forecast_to_markdown(forecast("T1003.001"))
    assert "# Verox Foresight" in md
    assert "Detectability:" in md
    assert "Rules likely to fire" in md
    assert "Quieter alternatives" in md


def test_html_renders_and_escapes():
    html = forecast_to_html(forecast("T1070.001"))
    assert "<!DOCTYPE html>" in html
    assert "Detectability:" in html
    # a forged action string must be escaped, not injected
    html2 = forecast_to_html(forecast(command="<script>alert(1)</script>"))
    assert "<script>alert(1)</script>" not in html2


def test_navigator_layer_shape():
    layer = navigator_layer([forecast("T1003.001"), forecast("T1070.001")], name="engagement A")
    assert layer["domain"] == "enterprise-attack"
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert {"T1003.001", "T1070.001"} <= ids
    # scores carried through, JSON-serialisable
    json.dumps(layer)
    assert all(0 <= t["score"] <= 100 for t in layer["techniques"])
