from veroxlib.foresight.model import Indicator, RuleMatch
from veroxlib.foresight.score import score_forecast


def _rule(level, rid="r"):
    return RuleMatch(id=rid, title="t", level=level, source="veroxlib-seed", technique="T1", why="w")


def test_empty_is_info_zero():
    score, level, breakdown = score_forecast([], [])
    assert score == 0 and level == "info" and breakdown == []


def test_single_critical_indicator_pushes_up():
    ind = Indicator("i", "clears logs", "critical", "windows_event_log_cleared")
    score, level, _ = score_forecast([_rule("critical")], [ind])
    assert score >= 55 and level in {"high", "critical"}


def test_diminishing_returns_cap_low_rules():
    rules = [_rule("low", f"r{i}") for i in range(20)]
    score, _level, _ = score_forecast(rules, [])
    assert score <= 100
    # 20 low rules must not beat one critical rule
    assert score < score_forecast([_rule("critical")], [])[0] + 30


def test_breakdown_is_explainable():
    score, _level, breakdown = score_forecast([_rule("high")], [])
    assert breakdown and all(c.points > 0 and c.reason for c in breakdown)
    assert sum(c.points for c in breakdown) == score


def test_duplicate_rule_counted_once():
    score_dup = score_forecast([_rule("high", "same"), _rule("high", "same")], [])[0]
    score_one = score_forecast([_rule("high", "same")], [])[0]
    assert score_dup == score_one


def test_level_thresholds():
    assert score_forecast([], [])[1] == "info"
    assert score_forecast([_rule("critical"), _rule("critical", "r2")],
                          [Indicator("i", "d", "critical", "c")])[1] == "critical"
