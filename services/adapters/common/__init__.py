"""Shared code for the five platform adapters."""

from .base import BaseAdapter
from .errors import AdapterError, InvalidRequest, PortalFailure, PortalRefusal
from .models import AdapterRequest, AdapterResponse, Operation, Outcome

__all__ = [
    "AdapterError",
    "AdapterRequest",
    "AdapterResponse",
    "BaseAdapter",
    "InvalidRequest",
    "Operation",
    "Outcome",
    "PortalFailure",
    "PortalRefusal",
]
