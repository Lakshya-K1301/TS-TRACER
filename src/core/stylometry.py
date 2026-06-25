"""
stylometry.py — TS Tracer Threat Intelligence Platform
Lightweight NLP fingerprinting module.

Extracts a 6-dimensional stylometric fingerprint from raw text using pure
Python math (re, string, numpy) — no heavy ML dependencies required.

Feature vector layout (fixed order — do not change without bumping version):
  [0] punctuation_density   — punctuation chars / total chars
  [1] capitalization_ratio  — uppercase letters / total letters
  [2] avg_word_length_norm  — mean word length / 15.0, capped at 1.0
  [3] excessive_punctuation — consecutive-punct runs / total words
  [4] code_switch_index     — Hinglish/scam keyword hits / total words
  [5] type_vocab_ratio      — unique words / total words (lexical diversity)

Fixes applied
-------------
- warnings.warn() replaced with logger.warning() so missing keyword file
  appears in the application log rather than being swallowed silently.
- Unused `Counter` import removed.
- `os` import removed (unused).
"""

import logging
import re
import string
from pathlib import Path
from typing import Optional

import numpy as np

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level compiled patterns
# ---------------------------------------------------------------------------

#: Matches 2+ consecutive punctuation characters ("!!!", "???", "..")
_CONSEC_PUNCT_RE: re.Pattern = re.compile(
    r'[' + re.escape(string.punctuation) + r']{2,}'
)

#: Word tokeniser — sequences of non-whitespace, non-punctuation chars
_WORD_RE: re.Pattern = re.compile(r"[^\s\W]+", flags=re.UNICODE)

_AVG_WORD_LEN_DIVISOR: float = 15.0

#: Fallback keyword list used when the external file is missing or empty
_DEFAULT_KEYWORDS: list[str] = [
    "bhai", "paisa", "leak", "scam", "jaldi", "pay", "karo",
    "dm", "fast", "free", "lottery", "hack", "yaar", "paise",
    "airdrop", "refer", "withdraw", "invest", "recharge", "claim",
]

#: Default external keyword file path (relative to this module's directory)
_DEFAULT_KEYWORD_FILE: Path = Path(__file__).parent / "hinglish_keywords.txt"

#: Current fingerprint dimensionality — checked at load time in stylometry_report
FINGERPRINT_DIMS: int = 6


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class StylometryEngine:
    """
    Extracts stylometric fingerprints and computes cosine similarity.

    All feature values are normalised to [0.0, 1.0].

    Parameters
    ----------
    keyword_file:
        Path to a plain-text file of Hinglish/scam keywords, one per line.
        Missing file → falls back to built-in seed list (logged as a warning).
        Pass ``None`` to use only the seed list (useful in tests).
    """

    def __init__(self, keyword_file: Optional[Path] = _DEFAULT_KEYWORD_FILE) -> None:
        keywords = self._load_keywords(keyword_file)
        pattern_body = r'\b(?:' + '|'.join(re.escape(k) for k in keywords) + r')\b'
        self._hinglish_re: re.Pattern = re.compile(pattern_body, flags=re.IGNORECASE)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def extract_fingerprint(self, text: str) -> np.ndarray:
        """
        Return a (6,) float32 array of stylometric features for *text*.
        All values are clamped to [0.0, 1.0].
        """
        if not isinstance(text, str):
            text = str(text) if text is not None else ""

        features = np.array(
            [
                self._punctuation_density(text),
                self._capitalization_ratio(text),
                self._avg_word_length_normalized(text),
                self._excessive_punctuation(text),
                self._code_switch_index(text),
                self._type_vocab_ratio(text),
            ],
            dtype=np.float32,
        )
        return np.clip(features, 0.0, 1.0)

    def calculate_similarity(
        self,
        vector_a: np.ndarray,
        vector_b: np.ndarray,
    ) -> float:
        """
        Cosine similarity in [0.0, 1.0] between two fingerprint vectors.

        Returns 0.0 if either vector is the zero vector.
        """
        a = np.asarray(vector_a, dtype=np.float32)
        b = np.asarray(vector_b, dtype=np.float32)
        norm_a, norm_b = float(np.linalg.norm(a)), float(np.linalg.norm(b))
        if norm_a == 0.0 or norm_b == 0.0:
            return 0.0
        return float(np.clip(np.dot(a, b) / (norm_a * norm_b), 0.0, 1.0))

    # ------------------------------------------------------------------
    # Private feature extractors
    # ------------------------------------------------------------------

    @staticmethod
    def _punctuation_density(text: str) -> float:
        total = len(text)
        if total == 0:
            return 0.0
        punct_set = set(string.punctuation)
        return sum(1 for ch in text if ch in punct_set) / total

    @staticmethod
    def _capitalization_ratio(text: str) -> float:
        letters = [ch for ch in text if ch.isalpha()]
        if not letters:
            return 0.0
        return sum(1 for ch in letters if ch.isupper()) / len(letters)

    @staticmethod
    def _avg_word_length_normalized(text: str) -> float:
        words = _WORD_RE.findall(text)
        if not words:
            return 0.0
        return min(sum(len(w) for w in words) / len(words) / _AVG_WORD_LEN_DIVISOR, 1.0)

    @staticmethod
    def _excessive_punctuation(text: str) -> float:
        words = _WORD_RE.findall(text)
        if not words:
            return 0.0
        return min(len(_CONSEC_PUNCT_RE.findall(text)) / len(words), 1.0)

    def _code_switch_index(self, text: str) -> float:
        words = _WORD_RE.findall(text)
        if not words:
            return 0.0
        return min(len(self._hinglish_re.findall(text)) / len(words), 1.0)

    @staticmethod
    def _type_vocab_ratio(text: str) -> float:
        words = _WORD_RE.findall(text.lower())
        if not words:
            return 0.0
        return len(set(words)) / len(words)

    # ------------------------------------------------------------------
    # Keyword loader
    # ------------------------------------------------------------------

    @staticmethod
    def _load_keywords(keyword_file: Optional[Path]) -> list[str]:
        """
        Load keywords from *keyword_file*; fall back to seed list on any issue.
        Uses logger.warning instead of warnings.warn so the message reaches
        the application's log handlers.
        """
        if keyword_file is None:
            return _DEFAULT_KEYWORDS

        path = Path(keyword_file)
        if not path.exists():
            logger.warning(
                "Hinglish keyword file not found: %s — "
                "using built-in seed list (%d keywords). "
                "Create the file to extend coverage.",
                path, len(_DEFAULT_KEYWORDS),
            )
            return _DEFAULT_KEYWORDS

        keywords: list[str] = []
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    keywords.append(stripped.lower())

        if not keywords:
            logger.warning(
                "Keyword file %s is empty — using built-in seed list.", path
            )
            return _DEFAULT_KEYWORDS

        logger.info("Loaded %d Hinglish keywords from %s", len(keywords), path)
        return keywords


# ---------------------------------------------------------------------------
# Quick self-test  (python stylometry.py)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    engine = StylometryEngine(keyword_file=None)

    text_a = (
        "BHAI!!! Free lottery results OUT now!! DM karo FAST — paisa aayega!! "
        "Yeh SCAM nahi hai, trust karo. Pay now and HACK the system jaldi!!!"
    )
    text_b = (
        "Please review the attached quarterly report at your earliest convenience. "
        "The financial projections have been updated to reflect the revised risk model."
    )

    fp_a = engine.extract_fingerprint(text_a)
    fp_b = engine.extract_fingerprint(text_b)
    fp_empty = engine.extract_fingerprint("")

    feature_labels = [
        "punct_density    ",
        "cap_ratio        ",
        "avg_word_len_norm",
        "excess_punct     ",
        "code_switch_idx  ",
        "type_vocab_ratio ",
    ]

    print("=" * 64)
    print("  StylometryEngine — Fingerprint Extraction Demo")
    print("=" * 64)
    for label, (a, b) in zip(feature_labels, zip(fp_a, fp_b)):
        bar_a = "█" * int(a * 20)
        bar_b = "█" * int(b * 20)
        print(f"  {label}  A={a:.3f} {bar_a:<20}  B={b:.3f} {bar_b}")

    print("-" * 64)
    print(f"  Similarity (scam vs professional): "
          f"{engine.calculate_similarity(fp_a, fp_b):.4f}  (expect LOW)")
    print(f"  Similarity (scam vs itself)      : "
          f"{engine.calculate_similarity(fp_a, fp_a):.4f}  (expect 1.0)")
    print(f"  Empty fingerprint dims: {fp_empty.shape}")
    print("=" * 64)