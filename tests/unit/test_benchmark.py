import pytest

from mcp_gateway.benchmark import percentile
from mcp_gateway.showcase import wilson_ci95


def test_nearest_rank_percentiles() -> None:
    values = [5.0, 1.0, 4.0, 2.0, 3.0]
    assert percentile(values, 0.50) == 3.0
    assert percentile(values, 0.95) == 5.0


def test_percentile_rejects_empty_input() -> None:
    with pytest.raises(ValueError):
        percentile([], 0.95)


def test_wilson_ci95_bounds() -> None:
    assert wilson_ci95(0, 0) == [0.0, 0.0]
    lo_zero, hi_zero = wilson_ci95(0, 5)
    assert lo_zero == 0.0
    assert 0.40 < hi_zero < 0.50
    lo_full, hi_full = wilson_ci95(5, 5)
    assert 0.50 < lo_full < 0.60
    assert hi_full == 1.0
    lo_mid, hi_mid = wilson_ci95(3, 5)
    assert 0.20 < lo_mid < 0.60 < hi_mid < 0.90
