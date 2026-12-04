"""Inspector registry."""

from __future__ import annotations

from .base import Inspector, InspectorOutcome
from .c2pa import C2paInspector
from .file_metadata import FileMetadataInspector
from .image_threats import ImageThreatInspector
from .office_metadata import OfficeMetadataInspector
from .pdf_metadata import PdfMetadataInspector
from .text_markers import TextMarkerInspector
from .unicode_scan import UnicodeInspector


def default_inspectors() -> list[Inspector]:
    return [
        UnicodeInspector(),
        TextMarkerInspector(),
        FileMetadataInspector(),
        ImageThreatInspector(),
        OfficeMetadataInspector(),
        PdfMetadataInspector(),
        C2paInspector(),
    ]


__all__ = [
    "C2paInspector",
    "FileMetadataInspector",
    "ImageThreatInspector",
    "Inspector",
    "InspectorOutcome",
    "OfficeMetadataInspector",
    "PdfMetadataInspector",
    "TextMarkerInspector",
    "UnicodeInspector",
    "default_inspectors",
]
