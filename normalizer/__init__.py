"""Module 3: Path Normalizer. Turns /users/123 and /users/456 into /users/{id}."""
from .learner import PathLearner
from .rules import classify_segment, normalize_path

__all__ = ["PathLearner", "classify_segment", "normalize_path"]
