"""srif_agent: a bounded, read-only agent loop. Stdlib only; knows nothing about SRIF (a test fails if it imports `app`).
Meant to become its own repository; SRIF talks to it through run() and the callables it passes in. See README.md."""
from .core import Limits, Result, Workspace, run

__all__ = ["Limits", "Result", "Workspace", "run"]
