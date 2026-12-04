"""Structural threat checks for image files, standard library only.

These checks report facts about an image's container that are commonly used
to hide or deliver content: bytes after the end of the image, other file
formats embedded inside it, a file extension that does not match the content,
declared dimensions large enough to exhaust memory when decoded, damaged PNG
chunks, and active or external content in SVG.

A finding here states what is in the file. It is not a malware verdict: the
tool cannot say whether hidden content is harmful, and the absence of a
finding does not mean a file is safe.
"""

from __future__ import annotations

from pathlib import PurePath

from ..artifact import Artifact
from ..excerpt import Quote, quote_block, quote_region
from ..image_structure import (
    MAX_PNG_CHUNKS,
    MAX_SAFE_PIXELS,
    MAX_TOTAL_INFLATE_BYTES,
    SVG_REMOVABLE_ACTIVE,
    InflateBudget,
    SvgScan,
    container_of,
    declared_dimensions,
    find_polyglot_zip_eocd,
    is_non_image_type,
    iter_png_text_values,
    jpeg_declares_appended_images,
    jpeg_layout,
    png_dimensions,
    png_layout,
    scan_container,
    scan_svg,
    sniff_binary_signatures,
    sniff_file_type,
    sniff_text_markers,
    svg_is_root,
    svg_root_present,
)
from ..model import EvidenceClass, EvidenceLabel, Finding, Severity
from ..transform.file_strip import (
    JPEG_STRIP_MARKERS,
    PNG_STRIP_CHUNKS,
    strip_svg_active_content,
    strip_svg_metadata,
)
from ..validate.svg import validate_svg_strip
from .base import InspectorOutcome

_DECLARED_BY_SUFFIX = {
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".gif": "gif",
    ".webp": "webp",
    ".bmp": "bmp",
    ".dib": "bmp",
    ".ico": "ico",
    ".cur": "cur",
    ".tif": "tiff",
    ".tiff": "tiff",
    ".heic": "heif",
    ".heif": "heif",
    ".avif": "avif",
    ".svg": "svg",
}
_STRIPPABLE_CONTAINERS = frozenset({"png", "jpeg", "gif", "webp"})
_STRIP_OP = "strip_image_metadata"
_SVG_ACTIVE_OP = "strip_svg_active_content"


#: Text markers whose hidden text is worth quoting in a report (bytes, lower case).
_EXCERPT_MARKERS = {
    "php": b"<?php",
    "script": b"<script",
    "iframe": b"<iframe",
    "html": b"<html",
    "shebang": b"#!/",
}


def _excerpt(data: bytes, offset: object, kind: str) -> Quote | None:
    """The full hidden text block that starts at ``offset`` (see ``excerpt.py``).

    Only quoted when the marker really sits at that file offset (inflated PNG
    text reports the chunk offset, which holds compressed bytes).
    """
    marker = _EXCERPT_MARKERS.get(kind)
    if marker is None or not isinstance(offset, int) or offset < 0:
        return None
    if data[offset : offset + len(marker)].lower() != marker:
        return None
    return quote_block(data, offset)


def _suffix(artifact: Artifact) -> str:
    """Lower-case suffix after dropping trailing dots and spaces.

    Windows drops them when it saves a file, so "a.svg. " lands as "a.svg".
    """
    if not artifact.ref.path:
        return ""
    name = PurePath(artifact.ref.path).name.rstrip(". ").lower()
    return PurePath(name).suffix if name else ""


def _is_svg(artifact: Artifact, declared: str | None) -> bool:
    """SVG checks run on an .svg suffix or on any text whose root element is svg."""
    if artifact.text is None:
        return False
    return declared == "svg" or svg_is_root(artifact.text)


class ImageThreatInspector:
    name = "image_threats"

    def applies_to(self, artifact: Artifact) -> bool:
        if container_of(artifact.data) is not None or _suffix(artifact) in _DECLARED_BY_SUFFIX:
            return True
        return artifact.text is not None and svg_is_root(artifact.text)

    def inspect(self, artifact: Artifact) -> InspectorOutcome:
        data = artifact.data
        findings: list[Finding] = []
        declared = _DECLARED_BY_SUFFIX.get(_suffix(artifact))
        container = container_of(data)

        mismatch = self._type_mismatch(declared, data, artifact.text)
        if mismatch is not None:
            findings.append(mismatch)

        if container is not None:
            findings.extend(self._container_checks(container, data))
        if artifact.text is not None and _is_svg(artifact, declared):
            # The SVG clean is routed by media type (an .svg name); claim a
            # removal only where that clean will actually run.
            cleanable = artifact.ref.media_type == "image/svg+xml"
            findings.extend(self._svg_checks(artifact.text, cleanable))
        return InspectorOutcome(findings=findings)

    # --- helpers ------------------------------------------------------------

    def _finding(
        self,
        category: str,
        severity: Severity,
        summary: str,
        details: dict[str, object],
        removable_by: list[str] | None = None,
    ) -> Finding:
        return Finding(
            detector=self.name,
            category=category,
            evidence_class=EvidenceClass.EMBEDDED_METADATA,
            severity=severity,
            summary=summary,
            label=EvidenceLabel.CONFIRMED,
            details=details,
            removable_by=removable_by or [],
        )

    def _type_mismatch(self, declared: str | None, data: bytes, text: str | None) -> Finding | None:
        if declared is None:
            return None
        if declared == "svg":
            if text is not None and svg_root_present(text):
                return None
            detected = sniff_file_type(data)
            if detected == "unknown" and text is not None:
                detected = "text without an <svg> element"
        else:
            detected = sniff_file_type(data)
            if detected == declared:
                return None
        details: dict[str, object] = {"declared": declared, "detected": detected}
        severity = Severity.WARNING if is_non_image_type(detected) else Severity.NOTICE
        if detected == "svg":
            # Unlike raster images, SVG can carry script that a browser runs.
            severity = Severity.WARNING
            details["reason"] = "SVG content can carry script; a raster suffix hides that"
        return self._finding(
            "type_mismatch",
            severity,
            f"File extension says {declared} but the content is {detected}",
            details,
        )

    def _container_checks(self, container: str, data: bytes) -> list[Finding]:
        findings: list[Finding] = []
        label = container.upper()
        removable = [_STRIP_OP] if container in _STRIPPABLE_CONTAINERS else []

        # Where the image ends; why the structure is damaged, if it is.
        malformed: str | None = None
        slack_reason: str | None = None  # benign reason for bytes after the end
        limited: str | None = None
        dimensions: list[tuple[int, int]] | None = None
        corrupt: list[str] = []
        bad_strippable = False
        appended_images = False
        budget = InflateBudget()
        # Text-marker hits in metadata payloads: (kind, region, offset, strippable).
        payload_hits: list[tuple[str, str, int, bool]] = []
        if container == "png":
            png = png_layout(data)  # the one walk; reused below
            end = png.end
            dimensions = png_dimensions(data, png)
            if png.limited:
                limited = (
                    f"PNG has more than {MAX_PNG_CHUNKS:,} chunks; only the first were checked"
                )
                removable = []
            # No readable chunks is reported by file_metadata; avoid a duplicate.
            elif end is None and png.chunks:
                malformed = f"{label} end marker not found; the file may be truncated or damaged"
            corrupt = [c.ctype.decode("ascii", "replace") for c in png.chunks if not c.crc_ok]
            bad_strippable = all(c.ctype in PNG_STRIP_CHUNKS for c in png.chunks if not c.crc_ok)
            for ctype, offset, value in iter_png_text_values(data, png, budget):
                # Inflated text has no file offset of its own: report the chunk's.
                for kind, at in sniff_text_markers(value):
                    payload_hits.append((kind, f"png {ctype} chunk", offset + at, True))
        elif container == "jpeg":
            jpeg = jpeg_layout(data)
            end = jpeg.end
            # A walk that fails before the scan is reported by file_metadata.
            if end is None and jpeg.first_sos is not None:
                malformed = f"{label} end marker not found; the file may be truncated or damaged"
            appended_images = jpeg_declares_appended_images(data, jpeg)
            for seg in jpeg.segments:
                if 0xE0 <= seg.marker <= 0xEF or seg.marker == 0xFE:
                    name = "COM" if seg.marker == 0xFE else f"APP{seg.marker - 0xE0}"
                    strippable = seg.marker in JPEG_STRIP_MARKERS and (
                        jpeg.first_sos is None or seg.start < jpeg.first_sos
                    )
                    payload = data[seg.payload_start : seg.end]
                    for kind, at in sniff_text_markers(payload):
                        payload_hits.append(
                            (kind, f"jpeg {name} segment", seg.payload_start + at, strippable)
                        )
        else:
            scan = scan_container(data, container)
            if scan is None:
                return findings
            end, malformed, slack_reason = scan.end, scan.malformed, scan.slack_reason
            limited, dimensions = scan.limited, scan.dimensions
            payload_hits.extend(scan.hits)
            if malformed is not None:
                removable = []  # the clean refuses a container it cannot fully read

        if malformed is not None:
            findings.append(
                self._finding(
                    "malformed_container",
                    Severity.INFO,
                    malformed,
                    {"container": container},
                )
            )
        hits: list[dict[str, object]] = []
        hits_strippable = True
        if end is not None and end < len(data):
            trailing = data[end:]
            # Appended images and TIFF/BMP slack can hold image data, where a
            # 3-byte signature matches by chance: there it counts only at the start.
            compressed = appended_images or slack_reason is not None
            sigs = sniff_binary_signatures(trailing, compressed=compressed)
            sigs += sniff_text_markers(trailing)
            details: dict[str, object] = {
                "container": container,
                "offset": end,
                "size": len(trailing),
                "signatures": sorted({kind for kind, _ in sigs}),
            }
            # What exactly is hidden there: readable text in full (bounded), or
            # just "binary" for archives, programs and image data.
            content = quote_region(trailing)
            details["content_kind"] = content.kind
            if content.text:
                details["content"] = content.text
            if content.more:
                details["content_more"] = content.more
            if appended_images:
                # Camera previews, HDR gain maps and motion-photo video live here.
                # The clean refuses such files, so nothing is marked removable.
                details["reason"] = "multi-picture/HDR/motion-photo container"
                removable = []
                severity = Severity.NOTICE
                summary = (
                    f"{len(trailing)} byte(s) follow the end of the {label} image; the file "
                    "declares additional images there (multi-picture / HDR gain map / "
                    "motion photo)"
                )
            elif not sigs and not trailing.strip(b"\x00"):
                # Some GIF/PNG encoders pad the file with NUL bytes.
                details["reason"] = "zero padding"
                severity = Severity.NOTICE
                summary = (
                    f"{len(trailing)} zero byte(s) of padding follow the end of the {label} image"
                )
            elif not sigs and container == "jpeg" and trailing.endswith(b"SEFT"):
                # Samsung phones append a "SEFT" trailer, e.g. which app a
                # screenshot captured. Hidden metadata, not image data.
                details["reason"] = "Samsung metadata trailer (SEFT)"
                severity = Severity.NOTICE
                summary = (
                    f"{len(trailing)} byte(s) of Samsung metadata (SEFT trailer) follow the "
                    f"end of the {label} image"
                )
            elif not sigs and slack_reason is not None:
                # BMP headers that cover the extra bytes; TIFF layouts with slack.
                details["reason"] = slack_reason
                severity = Severity.NOTICE
                summary = (
                    f"{len(trailing)} byte(s) follow the end of the {label} image ({slack_reason})"
                )
            else:
                severity = Severity.WARNING
                summary = (
                    f"{len(trailing)} byte(s) follow the end of the {label} image "
                    "(may hide a payload)"
                )
            findings.append(self._finding("trailing_data", severity, summary, details, removable))
            for kind, at in sigs:
                hits.append({"kind": kind, "region": "trailing_data", "offset": end + at})
            hits_strippable = bool(removable)

        eocd = find_polyglot_zip_eocd(data)
        if eocd is not None:
            hits.append({"kind": "zip", "region": "zip_end_of_central_directory", "offset": eocd})
            in_trailing = end is not None and eocd >= end
            hits_strippable = hits_strippable and in_trailing and bool(removable)

        for kind, region, offset, strippable in payload_hits:
            hits.append({"kind": kind, "region": region, "offset": offset})
            hits_strippable = hits_strippable and strippable

        for hit in hits:
            quote = _excerpt(data, hit["offset"], str(hit["kind"]))
            if quote is not None and quote.text:
                hit["excerpt"] = quote.text
                if quote.more:
                    hit["excerpt_more"] = quote.more
        if hits:
            kinds = sorted({str(h["kind"]) for h in hits})
            findings.append(
                self._finding(
                    "embedded_file_signature",
                    Severity.WARNING,
                    f"{len(hits)} file or script signature(s) found inside the {label} image "
                    f"where none belong: {', '.join(kinds)} (may indicate a hidden payload)",
                    {"container": container, "hits": hits},
                    removable if hits_strippable else [],
                )
            )

        if budget.exhausted:
            mib = MAX_TOTAL_INFLATE_BYTES // (1024 * 1024)
            findings.append(
                self._finding(
                    "scan_limited",
                    Severity.INFO,
                    f"PNG text chunks inflate to more than {mib} MiB; only the first {mib} MiB "
                    "were scanned for embedded signatures",
                    {"container": container, "inflated_bytes": budget.used},
                )
            )

        if limited is not None:
            findings.append(
                self._finding("scan_limited", Severity.INFO, limited, {"container": container})
            )

        if dimensions is None:
            dimensions = declared_dimensions(data)
        largest = max(dimensions, key=lambda wh: wh[0] * wh[1], default=None)
        if largest is not None and largest[0] * largest[1] > MAX_SAFE_PIXELS:
            w, h = largest
            findings.append(
                self._finding(
                    "decompression_bomb_risk",
                    Severity.WARNING,
                    f"{label} declares {w}x{h} = {w * h:,} pixels, above the "
                    f"{MAX_SAFE_PIXELS:,}-pixel limit many decoders refuse "
                    "(decompression-bomb risk)",
                    {"container": container, "width": w, "height": h, "pixels": w * h},
                )
            )

        if corrupt:
            findings.append(
                self._finding(
                    "corrupt_chunk",
                    Severity.NOTICE,
                    f"PNG has {len(corrupt)} chunk(s) whose CRC does not match: "
                    f"{', '.join(sorted(set(corrupt)))}",
                    {"container": "png", "chunks": corrupt},
                    [_STRIP_OP] if bad_strippable else [],
                )
            )
        return findings

    def _svg_checks(self, text: str, cleanable: bool) -> list[Finding]:
        findings: list[Finding] = []
        scan = scan_svg(text)
        if scan.entity_risk == "simple_text_entities":
            findings.append(
                self._finding(
                    "svg_xml_entities",
                    Severity.NOTICE,
                    "SVG declares only simple text entities in a DOCTYPE (common in older "
                    "Illustrator exports); litmus will not parse or clean it",
                    {"container": "svg", "risk": scan.entity_risk},
                )
            )
        elif scan.entity_risk is not None:
            findings.append(
                self._finding(
                    "svg_xml_entities",
                    Severity.WARNING,
                    "SVG declares XML entities in a DOCTYPE (XXE or entity-expansion risk); "
                    "litmus will not parse or clean it",
                    {"container": "svg", "risk": scan.entity_risk},
                )
            )
        if scan.active:
            kinds = ", ".join(f"{k} ({n})" for k, n in sorted(scan.active.items()))
            findings.append(
                self._finding(
                    "svg_active_content",
                    Severity.WARNING,
                    f"SVG contains content that can run or embed other documents when "
                    f"opened in a browser: {kinds}",
                    {"container": "svg", "kinds": dict(sorted(scan.active.items()))},
                    [_SVG_ACTIVE_OP]
                    if cleanable and self._clean_removes_active(text, scan)
                    else [],
                )
            )
        if scan.foreign_objects:
            # Diagram tools (Mermaid, draw.io) use foreignObject for HTML labels.
            # Scripts, handlers and frames inside it are reported above.
            findings.append(
                self._finding(
                    "svg_foreign_object",
                    Severity.NOTICE,
                    f"SVG embeds {scan.foreign_objects} foreignObject element(s) (HTML content "
                    "inside the drawing; diagram tools use it for labels)",
                    {"container": "svg", "count": scan.foreign_objects},
                )
            )
        if scan.external_references:
            findings.append(
                self._finding(
                    "svg_external_reference",
                    Severity.NOTICE,
                    f"SVG references {scan.external_references} external resource(s) "
                    "(can track or load remote content when opened)",
                    {"container": "svg", "count": scan.external_references},
                )
            )
        return findings

    @staticmethod
    def _clean_removes_active(text: str, scan: SvgScan) -> bool:
        """Claim removability only if the clean would be accepted and leave none."""
        if scan.declares_entities or not all(k in SVG_REMOVABLE_ACTIVE for k in scan.active):
            return False
        cleaned, _ = strip_svg_active_content(strip_svg_metadata(text)[0])
        if scan_svg(cleaned).active:
            return False
        return validate_svg_strip(text, cleaned).all_passed is True
