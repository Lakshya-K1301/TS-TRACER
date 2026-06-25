"""
stylo_math.py — TS Tracer  ·  Shared Stylometry Comparison Math
===================================================================
Extracted from stylometry_report.py (3rd pass) so reincarnation_detector.py
can reuse the SAME standardized-cosine-similarity logic instead of
re-implementing (and potentially re-breaking) it.

Why standardization matters here specifically: a reincarnation match is a
serious claim — "this new channel is probably the same operator as one that
just went dark." If the comparison reused raw, unstandardized cosine
similarity (the bug fixed in stylometry_report.py — see _standardize()'s
docstring below), nearly every pair of channels would score ~0.99 similar
regardless of actual writing style, making the whole feature worthless
noise. Population-relative standardization is what makes "similarity" mean
anything here.
"""

from __future__ import annotations

import numpy as np


def cosine(a: np.ndarray, b: np.ndarray) -> float:
    """Cosine similarity, clipped to [0, 1] (negative similarity reads as 0 — 'not similar')."""
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    if na == 0.0 or nb == 0.0:
        return 0.0
    return float(np.clip(np.dot(a, b) / (na * nb), 0.0, 1.0))


def standardize(vectors: list[np.ndarray]) -> list[np.ndarray]:
    """
    Z-score each feature dimension across the given population before
    measuring cosine similarity between any two vectors in it.

    Verified against real spider data: raw cosine similarity on these 6
    stylometry features averages ~0.99 between EVERY pair of channels,
    because most features live in a tight near-zero band and the two
    larger-magnitude features dominate every vector's direction almost
    identically — cosine similarity only measures angle, not scale, so it
    trivially reads "near-identical" for everyone. Standardizing removes
    that artifact: mean pairwise similarity on real data dropped from 0.99
    to ~0.0, and a 0.92 threshold went from matching 100% of pairs to
    isolating genuinely similar ones.

    NOTE: the *population* passed in matters, and there is a real failure
    mode to avoid — standardizing a batch of exactly 2 points always drives
    their cosine similarity toward 0 regardless of how similar the RAW
    vectors were, because z-scoring with n=2 centers on the mean of those
    two points, putting them equidistant in opposite directions from it.
    This was an actual bug in reincarnation_detector.py's first version
    (verified with a synthetic near-identical pair scoring 0% similarity)
    until standardization was moved to run once against the full population
    of channels with fingerprints, with pairwise comparisons drawn from that
    shared standardized set afterward. Never standardize a 2-item list when
    the goal is to compare those two items to each other.
    """
    if len(vectors) < 2:
        return vectors
    stacked = np.stack(vectors)
    mean = stacked.mean(axis=0)
    std = stacked.std(axis=0)
    std[std == 0] = 1.0  # avoid div-by-zero for a dimension with no variance in this population
    standardized = (stacked - mean) / std
    return [standardized[i] for i in range(standardized.shape[0])]
