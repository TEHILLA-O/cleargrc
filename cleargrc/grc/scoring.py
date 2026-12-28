"""Likelihood × impact scoring for the risk register."""

from __future__ import annotations


def inherent_score(likelihood: int, impact: int) -> int:
    return int(likelihood) * int(impact)


def residual_score(likelihood: int, impact: int) -> int:
    return int(likelihood) * int(impact)


def risk_band(score: int) -> str:
    if score >= 16:
        return "critical"
    if score >= 10:
        return "high"
    if score >= 5:
        return "medium"
    return "low"
