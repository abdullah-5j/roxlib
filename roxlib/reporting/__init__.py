"""Reporting: turn an engagement's record into executive/technical deliverables."""

from .data import collect
from .render import AUDIENCES, FORMATS, render_report

__all__ = ["collect", "render_report", "FORMATS", "AUDIENCES"]
