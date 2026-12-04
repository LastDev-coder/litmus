"""Deterministic metadata removal for image containers, standard library only.

This is the capability that turns the tool from *inspect-only* into
*inspect-and-remove* for the formats it already understands, without depending
on ``exiftool`` or ``c2patool``.

The design decision that makes removal safe to claim: **only ancillary metadata
is dropped; the pixel-bearing bytes are copied verbatim.** For PNG that is the
``IDAT`` stream; for JPEG it is everything from the first start-of-scan marker
through the end-of-image marker. ``image_data_digest`` hashes exactly those
bytes, so a caller can *prove* the image did not change — see
``validate/binary.py``. Bytes after the end of the image (after PNG ``IEND`` /
JPEG ``EOI``) are not part of the image; they are dropped and reported.

Colour-affecting chunks/segments (ICC profiles, gamma, palette, transparency)
are deliberately kept: dropping them would change how the image renders, which
would violate the quality-preservation contract.
"""

from __future__ import annotations

import hashlib
import struct

from ..image_structure import (
    JPEG_SOI,
    MAX_GIF_STEPS,
    MAX_PNG_CHUNKS,
    MAX_WEBP_CHUNKS,
    PNG_SIGNATURE,
    WEBP_BITSTREAMS,
    WEBP_IMAGE_CHUNKS,
    WEBP_METADATA_CHUNKS,
    WEBP_METADATA_FLAGS,
    GifWalk,
    PngLayout,
    RiffChunk,
    WebpWalk,
    jpeg_layout,
    png_layout,
    printable_id,
    strip_svg_metadata_blocks,
)
from ..image_structure import strip_svg_active_content as _strip_svg_active_content

# PNG ancillary chunks that carry metadata rather than image or colour data.
PNG_STRIP_CHUNKS = frozenset({b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME", b"caBX"})

# JPEG APPn/COM markers that carry metadata. APP0 (JFIF) is structural and
# APP2 (ICC) / APP14 (Adobe colour transform) affect rendering, so they stay.
JPEG_STRIP_MARKERS = frozenset({0xE1, 0xED, 0xEB, 0xEF, 0xFE})


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Refusals for files too large to walk completely (see the walk budgets).
PNG_LIMIT_REFUSAL = (
    f"the PNG has more than {MAX_PNG_CHUNKS:,} chunks; litmus cannot check it completely, "
    "so nothing was changed"
)
GIF_LIMIT_REFUSAL = (
    f"the GIF has more than {MAX_GIF_STEPS:,} blocks and sub-blocks; litmus cannot check it "
    "completely, so nothing was changed"
)
WEBP_LIMIT_REFUSAL = (
    f"the WebP has more than {MAX_WEBP_CHUNKS:,} chunks; litmus cannot check it completely, "
    "so nothing was changed"
)


# --- PNG --------------------------------------------------------------------


def strip_png_metadata(
    data: bytes, layout: PngLayout | None = None
) -> tuple[bytes, list[str], str]:
    """Return (new_bytes, removed_chunk_types, image_data_digest).

    Bytes after ``IEND`` are dropped and reported as trailing data. Pass the
    ``layout`` when you have it, so the PNG is walked once. A PNG over the
    chunk budget is returned unchanged (see ``PNG_LIMIT_REFUSAL``).
    """
    layout = layout or png_layout(data)
    if layout.limited:
        return data, [], ""
    kept: list[bytes] = [PNG_SIGNATURE]
    removed: list[str] = []
    for chunk in layout.chunks:
        if chunk.ctype in PNG_STRIP_CHUNKS:
            removed.append(chunk.ctype.decode("ascii", "replace"))
            continue
        kept.append(data[chunk.start : chunk.end])
    if layout.end is not None and layout.end < len(data):
        removed.append(f"trailing data ({len(data) - layout.end} bytes)")
    return b"".join(kept), removed, png_image_data_digest(data, layout)


def png_image_data_digest(data: bytes, layout: PngLayout | None = None) -> str:
    """Hash of the IDAT payloads in order; "" when the walk ran over budget."""
    layout = layout or png_layout(data)
    if layout.limited:
        return ""
    digest = hashlib.sha256()
    view = memoryview(data)
    for chunk in layout.chunks:
        if chunk.ctype == b"IDAT":
            digest.update(view[chunk.data_start : chunk.data_end])
    return digest.hexdigest()


# --- JPEG -------------------------------------------------------------------


def strip_jpeg_metadata(data: bytes) -> tuple[bytes, list[str], str]:
    """Return (new_bytes, removed_marker_names, scan_data_digest).

    Segments before the first start-of-scan are filtered; the scan data (pixel
    data) through EOI is copied byte-for-byte and hashed for the identity
    proof. Bytes after EOI are dropped and reported as trailing data.
    """
    layout = jpeg_layout(data)
    if layout.first_sos is None:
        # No SOS found (unusual/truncated): return input unchanged, no proof.
        return data, [], ""
    out = bytearray(JPEG_SOI)
    removed: list[str] = []
    for seg in layout.before_scan():
        if seg.marker in JPEG_STRIP_MARKERS:
            removed.append("COM" if seg.marker == 0xFE else f"APP{seg.marker - 0xE0}")
        else:
            out += data[seg.start : seg.end]
    scan_end = layout.end if layout.end is not None else len(data)
    scan = data[layout.first_sos : scan_end]
    out += scan
    if scan_end < len(data):
        removed.append(f"trailing data ({len(data) - scan_end} bytes)")
    return bytes(out), removed, _sha256(scan)


def jpeg_scan_digest(data: bytes) -> str:
    """Hash of the first SOS through EOI inclusive (to EOF if there is no EOI)."""
    layout = jpeg_layout(data)
    if layout.first_sos is None:
        return ""
    scan_end = layout.end if layout.end is not None else len(data)
    return _sha256(data[layout.first_sos : scan_end])


# --- GIF --------------------------------------------------------------------


def _counted(names: list[str]) -> list[str]:
    """Names in first-seen order, with a count when one repeats."""
    counts: dict[str, int] = {}
    for name in names:
        counts[name] = counts.get(name, 0) + 1
    return [name if c == 1 else f"{name} (x{c})" for name, c in counts.items()]


def _gif_block_name(label: int, application: bytes) -> str:
    if label == 0xFE:
        return "comment extension"
    return f"application extension {printable_id(application)}"


def _hash_gif_block(digest: hashlib._Hash, view: memoryview, start: int, end: int) -> None:
    digest.update(struct.pack(">Q", end - start))
    digest.update(view[start:end])


def strip_gif_metadata(data: bytes) -> tuple[bytes, list[str], str, str | None]:
    """Return (new_bytes, removed_block_names, display_digest, refusal).

    Drops comment extensions, application extensions other than the loop
    count and ICC profile ones, and any bytes after the trailer. Every other
    block (header, colour tables, graphic control and plain-text extensions,
    image descriptors and LZW data) is copied byte for byte. One walk does it
    all. A GIF without a trailer is returned unchanged; one too large to walk
    completely is returned unchanged with a ``refusal`` sentence.
    """
    out = bytearray()
    names: list[str] = []
    digest = hashlib.sha256()
    view = memoryview(data)
    walk = GifWalk(data)
    for block in walk:
        if block.is_metadata:
            names.append(_gif_block_name(block.label, block.application))
        else:
            out += view[block.start : block.end]
            _hash_gif_block(digest, view, block.start, block.end)
    if walk.limited:
        return data, [], "", GIF_LIMIT_REFUSAL
    if walk.end is None:
        return data, [], "", None
    removed = _counted(names)
    if walk.end < len(data):
        removed.append(f"trailing data ({len(data) - walk.end} bytes)")
    return bytes(out), removed, digest.hexdigest(), None


def gif_proof(data: bytes) -> tuple[str, bool]:
    """(display digest, complete) from one walk.

    The digest covers every block the strip keeps, in order, each with its
    length. Complete means a trailer ends the file and at least one image is
    whole. A walk over budget gives ("", False): nothing can be proven.
    """
    digest = hashlib.sha256()
    view = memoryview(data)
    has_image = False
    walk = GifWalk(data)
    for block in walk:
        has_image = has_image or block.kind == "image"
        if not block.is_metadata:
            _hash_gif_block(digest, view, block.start, block.end)
    if walk.limited:
        return "", False
    return digest.hexdigest(), has_image and walk.end == len(data)


def gif_display_digest(data: bytes) -> str:
    return gif_proof(data)[0]


# --- WebP -------------------------------------------------------------------


def _vp8x_without_metadata_flags(data: bytes, chunk: RiffChunk) -> bytearray:
    body = bytearray(data[chunk.start : chunk.data_end])
    if chunk.data_end > chunk.data_start:
        body[8] &= ~WEBP_METADATA_FLAGS & 0xFF
    return body


def strip_webp_metadata(data: bytes) -> tuple[bytes, list[str], str, str | None]:
    """Return (new_bytes, removed_chunk_names, image_digest, refusal).

    Drops the EXIF and XMP chunks and any bytes after the RIFF container,
    clears the VP8X EXIF/XMP flags and rewrites the RIFF size. Image chunks
    and the ICC profile are copied byte for byte. One walk does it all. A WebP
    that is not well formed is returned unchanged; one with too many chunks
    is returned unchanged with a ``refusal`` sentence.
    """
    out = bytearray(b"RIFF\x00\x00\x00\x00WEBP")
    names: list[str] = []
    digest = hashlib.sha256()
    walk = WebpWalk(data)
    for chunk in walk:
        if chunk.fourcc in WEBP_METADATA_CHUNKS:
            names.append(chunk.fourcc.decode("ascii").strip())
            continue
        if chunk.fourcc == b"VP8X":
            body = _vp8x_without_metadata_flags(data, chunk)
            digest.update(body)
        else:
            body = bytearray(data[chunk.start : chunk.data_end])
            if chunk.fourcc in WEBP_IMAGE_CHUNKS:
                digest.update(body)
        out += body
        if (chunk.data_end - chunk.data_start) & 1:
            out += b"\x00"  # padding to an even size, always zero
    if walk.limited:
        return data, [], "", WEBP_LIMIT_REFUSAL
    if walk.end is None or walk.problem is not None:
        return data, [], "", None
    struct.pack_into("<I", out, 4, len(out) - 8)
    removed = _counted(names)
    if walk.end < len(data):
        removed.append(f"trailing data ({len(data) - walk.end} bytes)")
    return bytes(out), removed, digest.hexdigest(), None


def webp_proof(data: bytes) -> tuple[str, bool]:
    """(image digest, complete) from one walk.

    The digest covers the image chunks (VP8, VP8L, ALPH, ANIM, ANMF, ICCP) in
    order, each with its FourCC and size, plus VP8X without its EXIF/XMP
    flags (canvas size and every other flag bit count). Complete means well
    formed, ending exactly at the RIFF end, and holding a bitstream.
    """
    digest = hashlib.sha256()
    has_bitstream = False
    walk = WebpWalk(data)
    for chunk in walk:
        has_bitstream = has_bitstream or chunk.fourcc in WEBP_BITSTREAMS
        if chunk.fourcc in WEBP_IMAGE_CHUNKS:
            digest.update(data[chunk.start : chunk.data_end])
        elif chunk.fourcc == b"VP8X":
            digest.update(_vp8x_without_metadata_flags(data, chunk))
    if walk.limited:
        return "", False
    complete = walk.problem is None and walk.end == len(data) and has_bitstream
    return digest.hexdigest(), complete


def webp_image_digest(data: bytes) -> str:
    return webp_proof(data)[0]


# --- SVG --------------------------------------------------------------------


def strip_svg_metadata(text: str) -> tuple[str, int]:
    """Remove <metadata>, XMP and xpacket blocks. Return (new_text, removed_count).

    The element rules are shared with the SVG proof (see ``image_structure``).
    """
    return strip_svg_metadata_blocks(text)


def strip_svg_active_content(text: str) -> tuple[str, dict[str, int]]:
    """Remove script elements, event-handler attributes and script URLs.

    Returns (new_text, removed counts by kind). See ``image_structure``.
    """
    return _strip_svg_active_content(text)
