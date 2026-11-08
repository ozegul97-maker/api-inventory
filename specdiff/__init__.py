"""Module 5: Spec Manager and Diff Engine."""
from .diff import diff_inventory, shape
from .models import DiffResult, Finding
from .spec import SpecError, SpecOperation, load_spec, parse_spec, spec_templates

__all__ = ["diff_inventory", "shape", "DiffResult", "Finding", "SpecError",
           "SpecOperation", "load_spec", "parse_spec", "spec_templates"]
