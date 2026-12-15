from tenantsaas.cli import _gate
from tenantsaas.evaluate import run_noisy_neighbour
from tenantsaas.throttle import Bucket, refill


def test_refill_is_capped() -> None:
    assert refill(0, 0, 100, 5, 10) == 10
    assert refill(2, 0, 0.5, 5, 10) == 4.5


def test_bucket_burst_then_rate() -> None:
    b = Bucket(5, 10)
    assert sum(b.take(0.0) for _ in range(20)) == 10
    assert sum(b.take(1.0) for _ in range(20)) == 5


def test_noisy_neighbour_protects_small_tenants() -> None:
    r = run_noisy_neighbour(seconds=10)["results"]
    assert r["no per-tenant limit"]["small-1 (free)"]["success_rate"] < 0.3
    assert r["per-tenant token buckets"]["small-1 (free)"]["success_rate"] > 0.95


def test_gate_requires_the_attacks_to_bite() -> None:
    iso = {"isolation": {"code with injected IDOR bugs + shared credentials": {"succeeded": []}}, "access": []}
    noisy = {"results": {"per-tenant token buckets": {"small-1 (free)": {"success_rate": 1.0}}}}
    assert any("not testing anything" in f for f in _gate(iso, noisy))
