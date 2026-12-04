"""Embedded file-metadata inspection, standard library only.

Parsers are intentionally defensive: a malformed container yields a finding
that says the container is malformed, never an exception and never a silent
empty result (brief §19).

Everything reported here is ``EMBEDDED_METADATA``: unsigned, trivially forged,
and trivially stripped. Signed provenance is handled in ``c2pa.py``.
"""

from __future__ import annotations

from ..artifact import Artifact
from ..exif import parse_exif_from_app1, parse_exif_from_tiff
from ..image_structure import (
    container_of,
    gif_sub_block_data,
    iter_gif_blocks,
    iter_webp_chunks,
    jpeg_layout,
    png_layout,
    printable_id,
    svg_is_root,
    tiff_header,
    tiff_metadata_fields,
    webp_exif_payload,
)
from ..model import EvidenceClass, EvidenceLabel, Finding, Severity
from ..transform.file_strip import JPEG_STRIP_MARKERS, PNG_STRIP_CHUNKS
from .base import InspectorOutcome

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8"
MAX_VALUE_CHARS = 200
_STRIP_OP = "strip_image_metadata"

# WebP chunks that carry metadata; the strip removes EXIF and XMP, keeps ICCP.
WEBP_METADATA_NAMES = {b"EXIF": "EXIF", b"XMP ": "XMP", b"ICCP": "ICCP"}

# PNG chunk types that carry metadata rather than image data.
PNG_METADATA_CHUNKS = {b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME", b"iCCP"}

JPEG_APP_NAMES = {
    0xE0: "APP0 (JFIF)",
    0xE1: "APP1 (Exif/XMP)",
    0xE2: "APP2 (ICC/FlashPix)",
    0xEB: "APP11 (JUMBF)",
    0xED: "APP13 (Photoshop IRB/IPTC)",
    0xEE: "APP14 (Adobe)",
    0xFE: "COM (comment)",
}


def _clean(value: bytes) -> str:
    return value.decode("utf-8", errors="replace")[:MAX_VALUE_CHARS]


def iter_png_chunks(data: bytes) -> list[tuple[str, bytes]]:
    """(chunk_type, chunk_data) for each complete chunk of the bounded PNG walk."""
    return [
        (chunk.ctype.decode("ascii", errors="replace"), data[chunk.data_start : chunk.data_end])
        for chunk in png_layout(data).chunks
    ]


def iter_jpeg_segments(data: bytes) -> list[tuple[int, bytes]]:
    """Yield (marker_byte, payload) for JPEG marker segments before the scan."""
    return [
        (seg.marker, data[seg.payload_start : seg.end])
        for seg in jpeg_layout(data).before_scan()
        if seg.end > seg.start + 2  # skip standalone markers (no length field)
    ]


def _is_jpeg_metadata_marker(marker: int) -> bool:
    """APPn (0xE0-0xEF) and COM (0xFE). Tables and frame headers are not metadata."""
    return 0xE0 <= marker <= 0xEF or marker == 0xFE


class FileMetadataInspector:
    name = "file_metadata"

    def applies_to(self, artifact: Artifact) -> bool:
        data = artifact.data
        if data.startswith(PNG_SIGNATURE) or data.startswith(JPEG_SIGNATURE):
            return True
        if container_of(data) in ("gif", "webp", "tiff"):
            return True
        if artifact.ref.media_type == "image/svg+xml":
            return True
        return artifact.text is not None and svg_is_root(artifact.text)

    def inspect(self, artifact: Artifact) -> InspectorOutcome:
        data = artifact.data
        if data.startswith(PNG_SIGNATURE):
            return InspectorOutcome(findings=self._png(data))
        if data.startswith(JPEG_SIGNATURE):
            return InspectorOutcome(findings=self._jpeg(data))
        kind = container_of(data)
        if kind == "gif":
            return InspectorOutcome(findings=self._gif(data))
        if kind == "webp":
            return InspectorOutcome(findings=self._webp(data))
        if kind == "tiff":
            return InspectorOutcome(findings=self._tiff(data))
        if artifact.text is not None:
            # The SVG clean is routed by media type, so only then is it removable.
            cleanable = artifact.ref.media_type == "image/svg+xml"
            return InspectorOutcome(findings=self._svg(artifact.text, cleanable))
        return InspectorOutcome.skipped("unsupported container for metadata inspection")

    def _finding(
        self,
        category: str,
        summary: str,
        details: dict[str, object],
        removable_by: list[str] | None = None,
    ) -> Finding:
        return Finding(
            detector=self.name,
            category=category,
            evidence_class=EvidenceClass.EMBEDDED_METADATA,
            severity=Severity.INFO,
            summary=summary,
            label=EvidenceLabel.CONFIRMED,
            details=details,
            # Set only when the strip op removes at least part of what is reported
            # (colour chunks/segments such as iCCP, APP0, APP2, APP14 are kept).
            removable_by=removable_by or [],
        )

    def _png(self, data: bytes) -> list[Finding]:
        layout = png_layout(data)
        if not layout.chunks:
            return [
                self._finding(
                    "malformed_container",
                    "PNG signature present but no readable chunks",
                    {"container": "png"},
                )
            ]
        findings: list[Finding] = []
        entries: dict[str, str] = {}
        present: list[str] = []
        for chunk in layout.chunks:
            if chunk.ctype not in PNG_METADATA_CHUNKS:
                continue
            ctype = chunk.ctype.decode("ascii", "replace")
            payload = data[chunk.data_start : chunk.data_end]
            present.append(ctype)
            if ctype == "tEXt" and b"\x00" in payload:
                key, _, value = payload.partition(b"\x00")
                entries[_clean(key)] = _clean(value)
            elif ctype == "iTXt" and b"\x00" in payload:
                key, _, rest = payload.partition(b"\x00")
                # compression flag, method, language tag, translated key, text
                parts = rest.split(b"\x00")
                entries[_clean(key)] = _clean(parts[-1]) if parts else ""
            elif ctype == "zTXt":
                key, _, _ = payload.partition(b"\x00")
                entries[_clean(key)] = "<compressed>"
        if present:
            strippable = any(c.encode("ascii", "replace") in PNG_STRIP_CHUNKS for c in present)
            findings.append(
                self._finding(
                    "png_metadata",
                    f"PNG carries {len(present)} metadata chunk(s)",
                    {"container": "png", "chunks": sorted(set(present)), "entries": entries},
                    ["strip_image_metadata"] if strippable else [],
                )
            )
        return findings

    def _jpeg(self, data: bytes) -> list[Finding]:
        layout = jpeg_layout(data)
        if layout.first_sos is None and layout.end is None:
            return [
                self._finding(
                    "malformed_container",
                    "JPEG signature present but its segments could not be read",
                    {"container": "jpeg"},
                )
            ]
        segments = [
            (marker, payload)
            for marker, payload in iter_jpeg_segments(data)
            if _is_jpeg_metadata_marker(marker)
        ]
        if not segments:
            return []
        found: dict[str, int] = {}
        exif: dict[str, object] = {}
        for marker, payload in segments:
            name = JPEG_APP_NAMES.get(marker, f"APP{marker - 0xE0}")
            if payload.startswith(b"http://ns.adobe.com/xap/1.0/"):
                name = "APP1 (XMP)"
            elif payload.startswith(b"Exif\x00\x00"):
                name = "APP1 (Exif)"
                exif = exif or parse_exif_from_app1(payload)
            found[name] = found.get(name, 0) + 1

        strippable = any(marker in JPEG_STRIP_MARKERS for marker, _ in segments)
        findings: list[Finding] = [
            self._finding(
                "jpeg_metadata",
                f"JPEG carries {sum(found.values())} metadata segment(s)",
                {"container": "jpeg", "segments": found},
                ["strip_image_metadata"] if strippable else [],
            )
        ]
        findings.extend(self._photo(exif, [_STRIP_OP]))
        return findings

    def _photo(self, exif: dict[str, object], removable_by: list[str]) -> list[Finding]:
        """``photo_location`` when EXIF holds GPS, else ``photo_exif`` when it holds anything."""
        if not exif:
            return []
        has_gps = "gps_latitude" in exif and "gps_longitude" in exif
        summary = "Photo embeds GPS location" if has_gps else "Photo embeds camera/EXIF details"
        return [
            Finding(
                detector=self.name,
                category="photo_location" if has_gps else "photo_exif",
                evidence_class=EvidenceClass.EMBEDDED_METADATA,
                # Location is the sharp privacy risk; flag it loudly.
                severity=Severity.WARNING if has_gps else Severity.NOTICE,
                summary=summary,
                label=EvidenceLabel.CONFIRMED,
                details=exif,
                removable_by=removable_by,
            )
        ]

    def _webp(self, data: bytes) -> list[Finding]:
        counts: dict[str, int] = {}
        tiff: bytes | None = None
        for chunk in iter_webp_chunks(data):  # one walk
            name = WEBP_METADATA_NAMES.get(chunk.fourcc)
            if name is None:
                continue
            counts[name] = counts.get(name, 0) + 1
            if name == "EXIF" and tiff is None:
                tiff = webp_exif_payload(data, chunk)
        if not counts:
            return []
        strippable = any(name != "ICCP" for name in counts)
        findings = [
            self._finding(
                "webp_metadata",
                f"WebP carries {sum(counts.values())} metadata chunk(s)",
                {"container": "webp", "chunks": sorted(counts)},
                [_STRIP_OP] if strippable else [],
            )
        ]
        findings.extend(self._photo(parse_exif_from_tiff(tiff) if tiff else {}, [_STRIP_OP]))
        return findings

    def _gif(self, data: bytes) -> list[Finding]:
        comments = 0
        first_comment: str | None = None
        applications: dict[str, int] = {}
        for block in iter_gif_blocks(data):
            if not block.is_metadata:
                continue
            if block.label == 0xFE:
                comments += 1
                if first_comment is None:
                    first_comment = _clean(gif_sub_block_data(data, block.start + 2))
            else:
                name = printable_id(block.application)
                applications[name] = applications.get(name, 0) + 1
        total = comments + sum(applications.values())
        if not total:
            return []
        details: dict[str, object] = {
            "container": "gif",
            "comments": comments,
            "application_extensions": applications,
        }
        if first_comment is not None:
            details["comment"] = first_comment
        return [
            self._finding(
                "gif_metadata",
                f"GIF carries {total} metadata extension(s)",
                details,
                [_STRIP_OP],
            )
        ]

    def _tiff(self, data: bytes) -> list[Finding]:
        fields = tiff_metadata_fields(data)
        if not fields:
            return []
        names = [name for name, _ in fields]
        entries = {name: _clean(value) for name, value in fields if value}
        # TIFF is inspect-only: nothing here is removable.
        findings = [
            self._finding(
                "tiff_metadata",
                f"TIFF carries {len(fields)} metadata tag(s)",
                {"container": "tiff", "tags": names, "entries": entries},
            )
        ]
        # Baseline TIFF tags (Software, DateTime) are not photo EXIF; only an EXIF
        # or GPS sub-IFD is. The EXIF reader handles classic TIFF, not BigTIFF.
        header = tiff_header(data)
        if header is not None and not header[1] and {"EXIF IFD", "GPS IFD"} & set(names):
            findings.extend(self._photo(parse_exif_from_tiff(data), []))
        return findings

    def _svg(self, text: str, cleanable: bool) -> list[Finding]:
        markers = {
            "metadata_element": "<metadata" in text,
            "xmp": "x:xmpmeta" in text or "adobe:ns:meta" in text,
            "dublin_core": "dc:" in text or "purl.org/dc/" in text,
            "rdf": "rdf:RDF" in text,
        }
        present = [k for k, v in markers.items() if v]
        if not present:
            return []
        return [
            self._finding(
                "svg_metadata",
                f"SVG carries metadata blocks: {', '.join(present)}",
                {"container": "svg", "blocks": present},
                ["strip_svg_metadata"] if cleanable else [],
            )
        ]
