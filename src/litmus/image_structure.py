"""Shared, bounds-checked structure parsers for image containers.

One definition of "where does this image end", "what does it declare" and
"what is hidden inside it", used by both the threat inspector and the
metadata strip, so detection and removal can never disagree about layout.

Every parser here takes untrusted bytes. They never raise on hostile input:
a structure that cannot be read yields ``None`` or a partial result.
"""

from __future__ import annotations

import html
import re
import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import NamedTuple

from .exif import EXIF_PREFIX, orientation_from_app1, orientation_from_tiff

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SOI = b"\xff\xd8"
GIF_SIGNATURES = (b"GIF87a", b"GIF89a")

# Pillow's default ``Image.MAX_IMAGE_PIXELS`` (about 89.5 megapixels). Above it
# Pillow warns of a decompression bomb, so it is a widely shared threshold.
MAX_SAFE_PIXELS = 89_478_485

#: Upper bound on bytes inflated from one compressed PNG text chunk.
MAX_INFLATE_BYTES = 1024 * 1024
#: Upper bound on bytes inflated from all text chunks of one file together.
MAX_TOTAL_INFLATE_BYTES = 8 * MAX_INFLATE_BYTES

# JPEG start-of-frame markers (SOF0-SOF15, excluding DHT, JPG and DAC).
_JPEG_SOF = frozenset(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}
# Markers that stand alone, with no length field.
_JPEG_STANDALONE = frozenset({0x01, *range(0xD0, 0xD9)})


# --- PNG --------------------------------------------------------------------


#: Chunks walked per PNG. Across 59,828 PNG files on a developer Mac the most
#: was 1,071 (and 208 for an animated PNG); beyond the budget the scan is
#: limited and the clean refuses.
MAX_PNG_CHUNKS = 100_000


class PngChunk(NamedTuple):
    ctype: bytes
    start: int  # offset of the length field
    data_start: int
    data_end: int
    end: int  # offset just past the CRC
    crc_ok: bool


@dataclass(frozen=True)
class PngLayout:
    chunks: list[PngChunk]
    end: int | None  # offset just past IEND's CRC; None if IEND was not reached
    limited: bool = False  # the chunk budget ran out before IEND


def png_layout(data: bytes) -> PngLayout:
    """Walk complete PNG chunks (length, type, data, CRC) up to IEND.

    This is the one bounded walk: callers that need several facts about a
    PNG take one layout and pass it on.
    """
    chunks: list[PngChunk] = []
    if not data.startswith(PNG_SIGNATURE):
        return PngLayout(chunks, None)
    view = memoryview(data)
    n = len(data)
    offset = len(PNG_SIGNATURE)
    while offset + 12 <= n:
        if len(chunks) >= MAX_PNG_CHUNKS:
            return PngLayout(chunks, None, limited=True)
        (length,) = struct.unpack_from(">I", data, offset)
        data_start = offset + 8
        data_end = data_start + length
        end = data_end + 4
        if end > n:
            break
        ctype = data[offset + 4 : offset + 8]
        (crc,) = struct.unpack_from(">I", data, data_end)
        crc_ok = zlib.crc32(view[offset + 4 : data_end]) & 0xFFFFFFFF == crc
        chunks.append(PngChunk(ctype, offset, data_start, data_end, end, crc_ok))
        offset = end
        if ctype == b"IEND":
            return PngLayout(chunks, end)
    return PngLayout(chunks, None)


def png_dimensions(data: bytes, layout: PngLayout) -> list[tuple[int, int]]:
    """The IHDR size, when IHDR is the first chunk."""
    chunks = layout.chunks
    if chunks and chunks[0].ctype == b"IHDR" and chunks[0].data_end - chunks[0].data_start >= 8:
        w, h = struct.unpack_from(">II", data, chunks[0].data_start)
        return [(w, h)]
    return []


def png_end_offset(data: bytes) -> int | None:
    return png_layout(data).end


def png_is_complete(data: bytes, layout: PngLayout | None = None) -> bool:
    """IHDR first, at least one IDAT, and IEND: the minimum a decoder needs."""
    layout = layout or png_layout(data)
    chunks = layout.chunks
    return (
        layout.end is not None
        and bool(chunks)
        and chunks[0].ctype == b"IHDR"
        and any(c.ctype == b"IDAT" for c in chunks)
    )


@dataclass
class InflateBudget:
    """One inflate allowance for a whole file, so many small bombs stay bounded."""

    remaining: int = MAX_TOTAL_INFLATE_BYTES
    used: int = 0
    exhausted: bool = False


def inflate_bounded(payload: bytes, budget: InflateBudget | None = None) -> bytes | None:
    """Inflate at most ``MAX_INFLATE_BYTES`` (and at most what ``budget`` has left).

    Returns None if the stream is invalid or the budget is spent.
    """
    limit = MAX_INFLATE_BYTES if budget is None else min(MAX_INFLATE_BYTES, budget.remaining)
    if limit <= 0:
        if budget is not None:
            budget.exhausted = True
        return None
    decompressor = zlib.decompressobj()
    try:
        out = decompressor.decompress(payload, limit)
    except zlib.error:
        return None
    if budget is not None:
        budget.remaining -= len(out)
        budget.used += len(out)
        if len(out) == limit < MAX_INFLATE_BYTES and not decompressor.eof:
            budget.exhausted = True
    return out


def iter_png_text_values(
    data: bytes, layout: PngLayout, budget: InflateBudget
) -> Iterator[tuple[str, int, bytes]]:
    """Yield (chunk_type, payload_offset, value) for tEXt/zTXt/iTXt one at a time.

    Compressed values share ``budget``. Callers scan each value and drop it, so
    memory stays bounded by one value, not by the whole file.
    """
    for chunk in layout.chunks:
        if chunk.ctype not in (b"tEXt", b"zTXt", b"iTXt"):
            continue
        payload = data[chunk.data_start : chunk.data_end]
        _, sep, rest = payload.partition(b"\x00")
        if not sep:
            continue
        value: bytes | None
        if chunk.ctype == b"tEXt":
            value = rest
        elif chunk.ctype == b"zTXt":
            value = inflate_bounded(rest[1:], budget) if rest else None
        else:  # iTXt: flag, method, language\0, translated keyword\0, text
            if len(rest) < 2:
                continue
            compressed = rest[0] == 1
            parts = rest[2:].split(b"\x00", 2)
            if len(parts) < 3:
                continue
            value = inflate_bounded(parts[2], budget) if compressed else parts[2]
        if value is not None:
            yield chunk.ctype.decode("ascii"), chunk.data_start, value


# --- JPEG -------------------------------------------------------------------


@dataclass(frozen=True)
class JpegSegment:
    marker: int
    start: int  # offset of the 0xFF that introduces the marker
    payload_start: int
    end: int  # offset just past the segment (payload_start == end if standalone)


@dataclass(frozen=True)
class JpegLayout:
    segments: list[JpegSegment] = field(default_factory=list)
    first_sos: int | None = None  # offset of the first start-of-scan marker
    end: int | None = None  # offset just past EOI; None if EOI was not reached

    def before_scan(self) -> list[JpegSegment]:
        if self.first_sos is None:
            return list(self.segments)
        return [s for s in self.segments if s.start < self.first_sos]


def _skip_entropy_coded(data: bytes, offset: int) -> int | None:
    """Return the offset of the 0xFF of the next real marker after scan data.

    Inside entropy-coded data, 0xFF00 is a stuffed byte and 0xFFD0-0xFFD7 are
    restart markers; neither ends the scan.
    """
    n = len(data)
    i = offset
    while True:
        j = data.find(b"\xff", i)
        if j < 0 or j + 1 >= n:
            return None
        nxt = data[j + 1]
        if nxt == 0x00 or 0xD0 <= nxt <= 0xD7:
            i = j + 2
        elif nxt == 0xFF:  # fill byte before a marker
            i = j + 1
        else:
            return j


def jpeg_layout(data: bytes) -> JpegLayout:
    """Walk every JPEG marker, including those between progressive scans, to EOI."""
    segments: list[JpegSegment] = []
    if not data.startswith(JPEG_SOI):
        return JpegLayout()
    n = len(data)
    first_sos: int | None = None
    offset = 2
    while offset < n and data[offset] == 0xFF:
        while offset + 1 < n and data[offset + 1] == 0xFF:  # fill bytes
            offset += 1
        if offset + 1 >= n:
            break
        marker = data[offset + 1]
        if marker == 0xD9:
            return JpegLayout(segments, first_sos, offset + 2)
        if marker in _JPEG_STANDALONE:
            segments.append(JpegSegment(marker, offset, offset + 2, offset + 2))
            offset += 2
            continue
        if marker == 0x00 or offset + 4 > n:
            break
        (length,) = struct.unpack_from(">H", data, offset + 2)
        end = offset + 2 + length
        if length < 2 or end > n:
            break
        segments.append(JpegSegment(marker, offset, offset + 4, end))
        if marker == 0xDA:
            if first_sos is None:
                first_sos = offset
            nxt = _skip_entropy_coded(data, end)
            if nxt is None:
                break
            offset = nxt
        else:
            offset = end
    return JpegLayout(segments, first_sos, None)


def jpeg_end_offset(data: bytes) -> int | None:
    return jpeg_layout(data).end


# XMP words that announce images or video stored after EOI (Google/Android
# container directory, Ultra HDR gain map, motion photo).
_APPENDED_XMP_MARKERS = (b"container:directory", b"gcontainer", b"hdrgm", b"motionphoto")


def jpeg_declares_appended_images(data: bytes, layout: JpegLayout | None = None) -> bool:
    """True if the JPEG declares extra images after EOI.

    That is an APP2 ``MPF`` index (multi-picture: camera previews, HDR gain
    maps) or an XMP container / HDR gain-map / motion-photo description.
    """
    layout = layout or jpeg_layout(data)
    for seg in layout.before_scan():
        payload = data[seg.payload_start : seg.end]
        if seg.marker == 0xE2 and payload.startswith(b"MPF\x00"):
            return True
        if seg.marker == 0xE1 and payload.startswith(b"http://ns.adobe.com/x"):
            lowered = payload.lower()
            if any(marker in lowered for marker in _APPENDED_XMP_MARKERS):
                return True
    return False


# --- GIF --------------------------------------------------------------------

#: Application identifiers (first 8 bytes) of extensions that change how a GIF
#: displays: the animation loop count (NETSCAPE2.0, ANIMEXTS1.0) and an ICC
#: colour profile (ICCRGBG1012). The strip keeps them in any form. It also
#: keeps any application extension whose first sub-block is not the standard
#: 11 bytes, since it cannot be sure what a reader makes of it.
GIF_KEEP_IDENTIFIERS = frozenset({b"NETSCAPE", b"ANIMEXTS", b"ICCRGBG1"})
#: Blocks plus sub-blocks walked per GIF. A real 32 MiB GIF has about 130,000
#: (255-byte sub-blocks); beyond the budget the scan is limited and the clean refuses.
MAX_GIF_STEPS = 1_000_000

# Distinct frame sizes remembered per GIF; beyond this only the largest is kept.
_GIF_MAX_DIMENSIONS = 256
# The shortest extension that can hold a marker: introducer, label, one
# sub-block of the 3-byte shebang, terminator. Shorter ones are not searched.
_GIF_MIN_MARKER_BLOCK = 7


class GifBlock(NamedTuple):
    kind: str  # "header", "extension", "image", "trailer", or "truncated" (an image)
    start: int
    end: int
    label: int = 0  # extension label: 0xF9 control, 0xFE comment, 0xFF application, 0x01 text
    application: bytes = b""  # first sub-block of an application extension (up to 11 bytes)
    width: int = 0
    height: int = 0
    standard_application: bool = False  # the first sub-block is exactly 11 bytes

    @property
    def is_metadata(self) -> bool:
        """A comment or a non-display application extension: what the strip drops."""
        if self.kind != "extension":
            return False
        if self.label == 0xFE:
            return True
        return (
            self.label == 0xFF
            and self.standard_application
            and self.application[:8] not in GIF_KEEP_IDENTIFIERS
        )


@dataclass(frozen=True)
class GifLayout:
    end: int | None  # offset just past the 0x3B trailer; None if not reached
    dimensions: list[tuple[int, int]]  # logical screen first, then distinct frame sizes
    limited: bool = False  # the step budget ran out before the end


def gif_sub_block_data(data: bytes, offset: int) -> bytes:
    """The bytes of a sub-block chain joined, as a decoder reads them."""
    out = bytearray()
    n = len(data)
    while offset < n:
        size = data[offset]
        offset += 1
        if size == 0:
            break
        out += data[offset : offset + size]
        offset += size
    return bytes(out)


class GifWalk:
    """One bounded pass over a GIF's blocks.

    Iterate it once. It yields the header (with the global colour table), each
    block and the trailer, and stops at the trailer or at the first block that
    cannot be read; an image cut short is yielded as ``truncated``. Afterwards
    ``end`` is the offset past the trailer (None if not reached) and
    ``limited`` is True if ``MAX_GIF_STEPS`` ran out first.
    """

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.end: int | None = None
        self.limited = False
        self._steps = 0

    def _skip_sub_blocks(self, offset: int) -> int | None:
        data, n, steps = self.data, len(self.data), self._steps
        while offset < n:
            if steps >= MAX_GIF_STEPS:
                self._steps, self.limited = steps, True
                return None
            steps += 1
            size = data[offset]
            offset += 1
            if size == 0:
                self._steps = steps
                return offset
            offset += size
        self._steps = steps
        return None

    def __iter__(self) -> Iterator[GifBlock]:
        data = self.data
        if data[:6] not in GIF_SIGNATURES or len(data) < 13:
            return
        n = len(data)
        packed = data[10]
        offset = 13
        if packed & 0x80:
            offset += 3 * (1 << ((packed & 0x07) + 1))
        if offset > n:
            return
        yield GifBlock("header", 0, offset)
        while offset < n:
            self._steps += 1
            if self._steps > MAX_GIF_STEPS:
                self.limited = True
                return
            block = data[offset]
            end: int | None
            if block == 0x3B:
                self.end = offset + 1
                yield GifBlock("trailer", offset, offset + 1)
                return
            if block == 0x21:  # extension: label byte, then sub-blocks
                if offset + 2 > n:
                    return
                label = data[offset + 1]
                application = b""
                standard = False
                if label == 0xFF and offset + 3 <= n:
                    first = data[offset + 2]
                    application = data[offset + 3 : offset + 3 + min(first, 11)]
                    standard = first == 11 and len(application) == 11
                end = self._skip_sub_blocks(offset + 2)
                if end is None:
                    return
                yield GifBlock(
                    "extension", offset, end, label, application, standard_application=standard
                )
            elif block == 0x2C:  # image descriptor (10 bytes), local colour table, LZW data
                if offset + 10 > n:
                    return
                width, height = struct.unpack_from("<HH", data, offset + 5)
                flags = data[offset + 9]
                body = offset + 10
                if flags & 0x80:
                    body += 3 * (1 << ((flags & 0x07) + 1))
                end = self._skip_sub_blocks(body + 1)  # +1: LZW minimum code size
                if end is None:
                    if not self.limited:
                        yield GifBlock("truncated", offset, n, width=width, height=height)
                    return
                yield GifBlock("image", offset, end, width=width, height=height)
            else:
                return
            offset = end


def iter_gif_blocks(data: bytes) -> Iterator[GifBlock]:
    """The blocks of a bounded walk (see ``GifWalk``)."""
    return iter(GifWalk(data))


class _GifSizes:
    """Logical screen size, then distinct frame sizes (bounded; the largest is kept)."""

    def __init__(self, data: bytes) -> None:
        self._dims: list[tuple[int, int]] = []
        if len(data) >= 10:
            self._dims.append(struct.unpack_from("<HH", data, 6))
        self._seen = set(self._dims)
        self._largest: tuple[int, int] | None = None

    def add(self, block: GifBlock) -> None:
        size = (block.width, block.height)
        if size in self._seen:
            return
        if len(self._seen) < _GIF_MAX_DIMENSIONS:
            self._seen.add(size)
            self._dims.append(size)
        elif self._largest is None or size[0] * size[1] > self._largest[0] * self._largest[1]:
            self._largest = size

    def result(self) -> list[tuple[int, int]]:
        return self._dims + ([self._largest] if self._largest is not None else [])


def gif_layout(data: bytes) -> GifLayout:
    """Walk header, colour tables, extensions and image blocks to the trailer."""
    if data[:6] not in GIF_SIGNATURES or len(data) < 13:
        return GifLayout(None, [])
    sizes = _GifSizes(data)
    walk = GifWalk(data)
    for block in walk:
        if block.kind in ("image", "truncated"):
            sizes.add(block)
    return GifLayout(walk.end, sizes.result(), walk.limited)


def gif_end_offset(data: bytes) -> int | None:
    return gif_layout(data).end


def printable_id(raw: bytes) -> str:
    """ASCII text of an identifier from a file, with anything else shown as '?'."""
    return "".join(chr(c) if 0x20 <= c < 0x7F else "?" for c in raw)


# --- results shared by the GIF, WebP, BMP, ICO/CUR, TIFF and HEIF/AVIF scans ----

#: (kind, region, offset, strippable): one signature or marker hit.
Hit = tuple[str, str, int, bool]


class _Hits:
    """Hits kept once per (kind, region), so memory stays bounded on any input."""

    def __init__(self) -> None:
        self._found: dict[tuple[str, str], tuple[int, bool]] = {}

    def _add(self, kind: str, region: str, offset: int, strippable: bool) -> None:
        old = self._found.get((kind, region))
        if old is None:
            self._found[(kind, region)] = (offset, strippable)
        else:
            self._found[(kind, region)] = (old[0], old[1] and strippable)

    def text(
        self, region: str, start: int, value: bytes, strippable: bool, *, exact: bool = True
    ) -> None:
        """Script and markup markers in a metadata value.

        ``exact`` is False when ``value`` was decoded (joined sub-blocks); the
        hit then reports ``start``, the offset of the structure.
        """
        for kind, at in sniff_text_markers(value):
            self._add(kind, region, start + at if exact else start, strippable)

    def everything(self, region: str, start: int, value: bytes) -> None:
        """File signatures and markers in bytes that belong to no structure."""
        for kind, at in sniff_binary_signatures(value) + sniff_text_markers(value):
            self._add(kind, region, start + at, False)

    def as_list(self) -> list[Hit]:
        return [(kind, region, at, ok) for (kind, region), (at, ok) in self._found.items()]


@dataclass(frozen=True)
class ContainerScan:
    end: int | None  # offset just past the image; None when it cannot be judged
    malformed: str | None = None  # why the structure is damaged, as a sentence
    slack_reason: str | None = None  # a benign reason bytes may follow ``end``
    hits: list[Hit] = field(default_factory=list)
    dimensions: list[tuple[int, int]] = field(default_factory=list)
    limited: str | None = None  # why only part of the file was checked


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorted, non-overlapping cover of ``ranges``: each byte is scanned once."""
    merged: list[tuple[int, int]] = []
    for start, stop in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], stop))
        else:
            merged.append((start, stop))
    return merged


def _scan_gif(data: bytes) -> ContainerScan:
    """One walk: frame sizes, the end, and markers in comments and application data."""
    hits = _Hits()
    sizes = _GifSizes(data)
    walk = GifWalk(data)
    for block in walk:
        if block.kind in ("image", "truncated"):
            sizes.add(block)
            continue
        if block.kind != "extension" or block.label not in (0xFE, 0xFF):
            continue
        if block.end - block.start < _GIF_MIN_MARKER_BLOCK:
            continue
        if block.label == 0xFE:
            region = "gif comment extension"
        else:
            region = f"gif application extension {printable_id(block.application)}"
        strippable = block.is_metadata
        if data[block.start + 2] + 4 == block.end - block.start:
            # One sub-block: its data is contiguous, so one search covers it.
            value = data[block.start + 3 : block.end - 1]
            hits.text(region, block.start + 3, value, strippable)
            continue
        # Raw bytes (what a PHP include reads) and joined sub-blocks (what a
        # GIF reader reads): a marker can hide across a sub-block length byte.
        hits.text(region, block.start, data[block.start : block.end], strippable)
        joined = gif_sub_block_data(data, block.start + 2)
        hits.text(region, block.start, joined, strippable, exact=False)
    if walk.limited:
        limited = (
            f"GIF has more than {MAX_GIF_STEPS:,} blocks and sub-blocks; "
            "only the first were checked"
        )
        return ContainerScan(
            None, None, hits=hits.as_list(), dimensions=sizes.result(), limited=limited
        )
    malformed = None
    if walk.end is None:
        malformed = "GIF end marker not found; the file may be truncated or damaged"
    return ContainerScan(walk.end, malformed, hits=hits.as_list(), dimensions=sizes.result())


# --- WebP (RIFF) --------------------------------------------------------------

#: Chunks that carry image data or change how it renders (ICC colour profile).
WEBP_IMAGE_CHUNKS = frozenset({b"VP8 ", b"VP8L", b"ALPH", b"ANIM", b"ANMF", b"ICCP"})
#: Chunks the strip drops.
WEBP_METADATA_CHUNKS = frozenset({b"EXIF", b"XMP "})
#: VP8X flag bits announcing EXIF (0x08) and XMP (0x04) chunks.
WEBP_METADATA_FLAGS = 0x0C
#: Chunks walked per WebP. Real animations have one chunk per frame; beyond
#: the budget the scan is limited and the clean refuses.
MAX_WEBP_CHUNKS = 100_000
_WEBP_FIRST_CHUNKS = frozenset({b"VP8 ", b"VP8L", b"VP8X"})
WEBP_BITSTREAMS = frozenset({b"VP8 ", b"VP8L", b"ANMF"})


def is_webp(data: bytes) -> bool:
    return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"


class RiffChunk(NamedTuple):
    fourcc: bytes
    start: int  # offset of the FourCC
    data_start: int
    data_end: int  # data_start + declared size
    end: int  # past the padding byte (or the container end, if that comes first)


@dataclass(frozen=True)
class WebpLayout:
    end: int | None  # 8 + RIFF size, when it fits in the file and the chunks fit in it
    problem: str | None  # why the container is not well formed
    limited: bool = False  # the chunk budget ran out before the end


def _riff_bounds(data: bytes) -> tuple[int, int]:
    """(declared end of the RIFF container, the end actually available)."""
    (riff_size,) = struct.unpack_from("<I", data, 4)
    declared_end = 8 + int(riff_size)
    return declared_end, min(declared_end, len(data))


class WebpWalk:
    """One bounded pass over the complete chunks inside a RIFF/WebP container.

    Iterate it once, to the end. Afterwards ``end`` is the RIFF end when the
    container is whole, ``problem`` says why it is not well formed, and
    ``limited`` is True if ``MAX_WEBP_CHUNKS`` ran out first.
    """

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.end: int | None = None
        self.problem: str | None = None
        self.limited = False

    def __iter__(self) -> Iterator[RiffChunk]:
        data = self.data
        if not is_webp(data):
            self.problem = "not a WebP file"
            return
        declared_end, limit = _riff_bounds(data)
        if declared_end < 12:
            self.problem = "WebP RIFF size is smaller than its own header"
            return
        offset, count = 12, 0
        first: bytes | None = None
        while offset + 8 <= limit:
            (size,) = struct.unpack_from("<I", data, offset + 4)
            data_end = offset + 8 + size
            if data_end > limit:
                break
            count += 1
            if count > MAX_WEBP_CHUNKS:
                self.limited = True
                return
            fourcc = data[offset : offset + 4]
            first = first or fourcc
            end = min(data_end + (size & 1), limit)
            yield RiffChunk(fourcc, offset, offset + 8, data_end, end)
            offset = end
        if declared_end > len(data):
            self.problem = "WebP RIFF size runs past the end of the file; the file may be truncated"
        elif offset + 8 <= limit:
            self.problem = f"WebP chunk at offset {offset} runs past the end of the RIFF container"
        else:
            self.end = declared_end
            if offset != limit:
                self.problem = (
                    f"WebP RIFF container holds {limit - offset} stray byte(s) after its last chunk"
                )
            elif first not in _WEBP_FIRST_CHUNKS:
                self.problem = "WebP does not start with a VP8, VP8L or VP8X chunk"


def iter_webp_chunks(data: bytes) -> Iterator[RiffChunk]:
    """The chunks of a bounded walk (see ``WebpWalk``)."""
    return iter(WebpWalk(data))


def webp_layout(data: bytes) -> WebpLayout:
    walk = WebpWalk(data)
    for _ in walk:
        pass
    return WebpLayout(walk.end, walk.problem, walk.limited)


def webp_exif_payload(data: bytes, chunk: RiffChunk) -> bytes:
    """The TIFF stream of an EXIF chunk (with or without ``Exif\\0\\0``)."""
    payload = data[chunk.data_start : chunk.data_end]
    return payload[len(EXIF_PREFIX) :] if payload.startswith(EXIF_PREFIX) else payload


def webp_exif_tiff(data: bytes) -> bytes | None:
    """The TIFF stream of the first EXIF chunk."""
    for chunk in iter_webp_chunks(data):
        if chunk.fourcc == b"EXIF":
            return webp_exif_payload(data, chunk)
    return None


def _u24(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 3], "little")


def _webp_chunk_size(data: bytes, chunk: RiffChunk) -> tuple[int, int] | None:
    """Canvas (VP8X), frame (VP8 / VP8L) or animation-frame (ANMF) size."""
    ds, size = chunk.data_start, chunk.data_end - chunk.data_start
    if chunk.fourcc == b"VP8X" and size >= 10:
        return 1 + _u24(data, ds + 4), 1 + _u24(data, ds + 7)
    if chunk.fourcc == b"ANMF" and size >= 12:
        return 1 + _u24(data, ds + 6), 1 + _u24(data, ds + 9)
    if chunk.fourcc == b"VP8 " and size >= 10 and data[ds + 3 : ds + 6] == b"\x9d\x01\x2a":
        w, h = struct.unpack_from("<HH", data, ds + 6)
        return w & 0x3FFF, h & 0x3FFF
    if chunk.fourcc == b"VP8L" and size >= 5 and data[ds] == 0x2F:
        (bits,) = struct.unpack_from("<I", data, ds + 1)
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    return None


def webp_dimensions(data: bytes) -> list[tuple[int, int]]:
    """Every size the chunks declare."""
    sizes = (_webp_chunk_size(data, chunk) for chunk in iter_webp_chunks(data))
    return [size for size in sizes if size is not None]


def _scan_webp(data: bytes) -> ContainerScan:
    """One walk: sizes, the end, and markers in the EXIF and XMP chunks."""
    hits = _Hits()
    dims: list[tuple[int, int]] = []
    walk = WebpWalk(data)
    for chunk in walk:
        size = _webp_chunk_size(data, chunk)
        if size is not None:
            dims.append(size)
        if chunk.fourcc in WEBP_METADATA_CHUNKS:
            name = chunk.fourcc.decode("ascii").strip()
            payload = data[chunk.data_start : chunk.data_end]
            hits.text(f"webp {name} chunk", chunk.data_start, payload, True)
    if walk.limited:
        limited = f"WebP has more than {MAX_WEBP_CHUNKS:,} chunks; only the first were checked"
        return ContainerScan(None, None, hits=hits.as_list(), dimensions=dims, limited=limited)
    return ContainerScan(walk.end, walk.problem, hits=hits.as_list(), dimensions=dims)


# --- BMP ----------------------------------------------------------------------

# DIB header sizes: OS/2 1.x (12), OS/2 2.x (16-64), Windows v3/v4/v5 (40/108/124).
_BMP_INFO_SIZES = frozenset({12, 108, 124, *range(16, 65, 4)})
_BMP_PROFILE_TYPES = frozenset({0x4D424544, 0x4C494E4B})  # 'MBED', 'LINK'


def is_bmp(data: bytes) -> bool:
    if len(data) < 18 or data[:2] != b"BM":
        return False
    (info_size,) = struct.unpack_from("<I", data, 14)
    return info_size in _BMP_INFO_SIZES


def _subtract(start: int, stop: int, hole: tuple[int, int] | None) -> list[tuple[int, int]]:
    """[start, stop) without ``hole``, as zero, one or two ranges."""
    if hole is None or hole[1] <= start or hole[0] >= stop:
        return [(start, stop)] if start < stop else []
    parts = [(start, hole[0]), (hole[1], stop)]
    return [(a, b) for a, b in parts if a < b]


def _scan_bmp(data: bytes) -> ContainerScan:
    n = len(data)
    bf_size, off_bits, info = struct.unpack_from("<I4xII", data, 2)
    header_end = 14 + info
    if header_end > n:
        return ContainerScan(None, "BMP header runs past the end of the file; it may be truncated")
    if info == 12:
        width, height, _, bpp = struct.unpack_from("<HHHH", data, 18)
        compression = size_image = colours = 0
        entry = 3
    else:
        width, height, _, bpp = struct.unpack_from("<iiHH", data, 18)
        compression = struct.unpack_from("<I", data, 30)[0] if info >= 20 else 0
        size_image = struct.unpack_from("<I", data, 34)[0] if info >= 24 else 0
        colours = struct.unpack_from("<I", data, 46)[0] if info >= 36 else 0
        entry = 4
    dims = [(abs(width), abs(height))]
    if width <= 0 or height == 0:
        return ContainerScan(
            None, f"BMP declares an invalid size of {width}x{height}", dimensions=dims
        )
    bitfields = compression in (3, 6) and info >= 40 and info != 64
    if info == 40 and bitfields:
        header_end += 12 if compression == 3 else 16  # colour masks after the header
    if off_bits < header_end:
        return ContainerScan(
            None, f"BMP pixel data offset {off_bits} lies inside its headers", dimensions=dims
        )
    if off_bits > n:
        return ContainerScan(
            None, f"BMP pixel data offset {off_bits} lies past the end of the file", dimensions=dims
        )

    profile: tuple[int, int] | None = None
    if info == 124:
        (cs_type,) = struct.unpack_from("<I", data, 70)
        p_offset, p_size = struct.unpack_from("<II", data, 126)
        if cs_type in _BMP_PROFILE_TYPES and p_size:
            profile = (14 + p_offset, 14 + p_offset + p_size)
            if profile[1] > n:
                return ContainerScan(
                    None, "BMP colour profile runs past the end of the file", dimensions=dims
                )

    pixel_size: int | None
    if (compression == 0 or bitfields or info == 12) and bpp in (1, 2, 4, 8, 16, 24, 32):
        pixel_size = ((width * bpp + 31) // 32) * 4 * abs(height)
    else:  # RLE, JPEG or PNG data: only the header knows its size
        pixel_size = size_image or None
    end: int | None
    if pixel_size is not None:
        end = off_bits + pixel_size
        if end > n:
            return ContainerScan(
                None,
                "BMP pixel data runs past the end of the file; the file may be truncated",
                dimensions=dims,
            )
    elif off_bits < bf_size <= n:
        end = bf_size
    else:
        end = None
    if end is not None and profile is not None:
        end = max(end, profile[1])

    slack = None
    declared = max(bf_size, off_bits + size_image if size_image else 0)
    if end is not None and end < n and declared > end:
        slack = "BMP headers declare more bytes than the pixel data needs"

    hits = _Hits()
    palette = colours if colours else (1 << bpp if bpp in (1, 2, 4, 8) else 0)
    palette_end = min(header_end + palette * entry, off_bits)
    for start, stop in _subtract(palette_end, off_bits, profile):
        hits.everything("bmp gap before pixel data", start, data[start:stop])
    return ContainerScan(end, None, slack, hits.as_list(), dims)


# --- ICO / CUR ----------------------------------------------------------------


def ico_kind(data: bytes) -> str | None:
    """ "ico" or "cur" for a Windows icon or cursor file, else None."""
    if len(data) < 6 or data[:2] != b"\x00\x00" or data[3] != 0 or data[2] not in (1, 2):
        return None
    (count,) = struct.unpack_from("<H", data, 4)
    if count == 0 or (len(data) >= 22 and data[9] != 0):  # entry reserved byte is 0
        return None
    return "ico" if data[2] == 1 else "cur"


def _ico_image_dimensions(data: bytes, start: int, stop: int) -> list[tuple[int, int]]:
    """Size declared by an embedded PNG (IHDR) or DIB header (height covers two masks)."""
    if data[start : start + 8] == PNG_SIGNATURE:
        if start + 24 <= stop and data[start + 12 : start + 16] == b"IHDR":
            w, h = struct.unpack_from(">II", data, start + 16)
            return [(w, h)]
        return []
    if start + 16 <= stop:
        (header,) = struct.unpack_from("<I", data, start)
        if header >= 40:
            w, h = struct.unpack_from("<ii", data, start + 4)
            return [(abs(w), abs(h) // 2)]
        if header == 12:
            w, h = struct.unpack_from("<HH", data, start + 4)
            return [(w, h // 2)]
    return []


def _scan_ico(data: bytes, kind: str) -> ContainerScan:
    label = kind.upper()
    n = len(data)
    (count,) = struct.unpack_from("<H", data, 4)
    directory_end = 6 + 16 * count
    if directory_end > n:
        return ContainerScan(
            None, f"{label} directory runs past the end of the file; it may be truncated"
        )
    images: list[tuple[int, int]] = []
    dims: list[tuple[int, int]] = []
    problem: str | None = None
    outside = False
    for i in range(count):
        size, offset = struct.unpack_from("<II", data, 6 + 16 * i + 8)
        where = f"{label} image {i + 1} of {count}"
        if size == 0 or offset + size > n:
            problem = problem or f"{where} lies outside the file (offset {offset}, size {size})"
            outside = True
        elif offset < directory_end:
            problem = problem or f"{where} overlaps the directory (offset {offset})"
        else:
            images.append((offset, offset + size))
            dims.extend(_ico_image_dimensions(data, offset, offset + size))
    end = None if outside else max((stop for _, stop in images), default=directory_end)
    hits = _Hits()
    cursor = directory_end
    for start, stop in sorted(images):
        if start > cursor:
            hits.everything(f"{kind} gap between images", cursor, data[cursor:start])
        cursor = max(cursor, stop)
    return ContainerScan(end, problem, hits=hits.as_list(), dimensions=dims)


# --- TIFF ---------------------------------------------------------------------

_TIFF_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
_TIFF_TYPE_SIZE |= {13: 4, 16: 8, 17: 8, 18: 8}
_TIFF_INT_FORMAT = {1: "B", 3: "H", 4: "I", 13: "I", 16: "Q", 18: "Q"}
#: Upper bounds that keep a hostile TIFF (IFD loops, huge counts) linear and small.
MAX_TIFF_IFDS = 1024
MAX_TIFF_ENTRIES = 1 << 17
MAX_TIFF_VALUES = 1 << 21
# Sub-IFD pointers: SubIFDs (a chain of its own); EXIF, GPS, Interoperability.
_TIFF_CHAINED_POINTERS = (330,)
_TIFF_SINGLE_POINTERS = (34665, 34853, 40965)
# (offsets tag, byte-counts tag, what the data is).
_TIFF_DATA_TAGS = (
    (273, 279, "strip"),
    (324, 325, "tile"),
    (513, 514, "JPEG thumbnail"),
    (288, 289, "free-space"),
)
_TIFF_TEXT_TAGS = {270: "ImageDescription", 305: "Software", 315: "Artist", 700: "XMP"}
#: Tags of the first IFD that carry metadata rather than image structure.
TIFF_METADATA_TAGS = {
    269: "DocumentName",
    270: "ImageDescription",
    271: "Make",
    272: "Model",
    305: "Software",
    306: "DateTime",
    315: "Artist",
    316: "HostComputer",
    700: "XMP",
    33432: "Copyright",
    33723: "IPTC",
    34377: "Photoshop",
    34665: "EXIF IFD",
    34675: "ICC profile",
    34853: "GPS IFD",
}


def tiff_header(data: bytes) -> tuple[str, bool, int] | None:
    """(byte order, is BigTIFF, offset of the first IFD), or None."""
    if len(data) < 8:
        return None
    if data[:2] == b"II":
        endian = "<"
    elif data[:2] == b"MM":
        endian = ">"
    else:
        return None
    (magic,) = struct.unpack_from(endian + "H", data, 2)
    if magic == 42:
        (first,) = struct.unpack_from(endian + "I", data, 4)
        return endian, False, int(first)
    if magic == 43 and len(data) >= 16:
        byte_size, zero, first = struct.unpack_from(endian + "HHQ", data, 4)
        if byte_size == 8 and zero == 0:
            return endian, True, int(first)
    return None


@dataclass(frozen=True)
class TiffEntry:
    tag: int
    ftype: int
    count: int
    pos: int  # file offset of the value; -1 when it lies outside the file
    size: int  # value size in bytes


@dataclass(frozen=True)
class TiffIfd:
    entries: dict[int, TiffEntry]
    entry_count: int
    next_offset: int
    end: int  # offset just past the IFD (including its next-IFD pointer)
    problem: str | None  # the first value that lies outside the file


def read_tiff_ifd(
    data: bytes, endian: str, big: bool, offset: int, max_entries: int
) -> TiffIfd | str | None:
    """One IFD; a problem sentence if it cannot be read; None if over ``max_entries``."""
    n = len(data)
    count_size, entry_size, word = (8, 20, "Q") if big else (2, 12, "I")
    if offset + count_size > n:
        return f"TIFF IFD at offset {offset} lies outside the file"
    (count,) = struct.unpack_from(endian + ("Q" if big else "H"), data, offset)
    end = offset + count_size + count * entry_size + (8 if big else 4)
    if end > n:
        return f"TIFF IFD at offset {offset} runs past the end of the file"
    if count > max_entries:
        return None
    inline = 8 if big else 4
    entries: dict[int, TiffEntry] = {}
    problem: str | None = None
    p = offset + count_size
    for _ in range(count):
        tag, ftype = struct.unpack_from(endian + "HH", data, p)
        (num,) = struct.unpack_from(endian + word, data, p + 4)
        size = _TIFF_TYPE_SIZE.get(ftype, 0) * num
        field_at = p + (12 if big else 8)
        pos = field_at
        if size > inline:
            (pos,) = struct.unpack_from(endian + word, data, field_at)
            if pos + size > n:
                problem = (
                    problem or f"TIFF tag {tag} value at offset {pos} runs past the end of the file"
                )
                pos = -1
        entries[tag] = TiffEntry(tag, ftype, num, pos, size)
        p += entry_size
    (next_offset,) = struct.unpack_from(endian + word, data, p)
    return TiffIfd(entries, count, int(next_offset), end, problem)


def tiff_ints(data: bytes, endian: str, entry: TiffEntry, limit: int) -> list[int]:
    """Up to ``limit`` integer values of an entry (BYTE/SHORT/LONG/IFD/LONG8)."""
    fmt = _TIFF_INT_FORMAT.get(entry.ftype)
    if fmt is None or entry.pos < 0 or limit <= 0:
        return []
    count = min(entry.count, limit)
    return [int(v) for v in struct.unpack_from(f"{endian}{count}{fmt}", data, entry.pos)]


def tiff_metadata_fields(data: bytes) -> list[tuple[str, bytes | None]]:
    """(name, ASCII value or None) for each metadata tag in the first IFD."""
    header = tiff_header(data)
    if header is None:
        return []
    endian, big, first = header
    ifd = read_tiff_ifd(data, endian, big, first, MAX_TIFF_ENTRIES)
    if not isinstance(ifd, TiffIfd):
        return []
    fields: list[tuple[str, bytes | None]] = []
    for tag, name in TIFF_METADATA_TAGS.items():
        entry = ifd.entries.get(tag)
        if entry is None:
            continue
        if entry.ftype == 2 and entry.pos >= 0:
            fields.append((name, data[entry.pos : entry.pos + entry.size].split(b"\x00", 1)[0]))
        else:
            fields.append((name, None))
    return fields


def _scan_tiff(data: bytes) -> ContainerScan:
    """Walk every IFD (with cycle detection) and every structure they reference.

    The image ends where the last referenced structure ends. TIFF writers
    may leave unreferenced bytes, so bytes after that are reported with a
    benign ``slack_reason`` unless a signature is found in them.
    """
    header = tiff_header(data)
    if header is None:
        return ContainerScan(None, "TIFF header cannot be read")
    endian, big, first = header
    n = len(data)
    inline = 8 if big else 4
    end = 16 if big else 8
    problem: str | None = None  # the first one found
    truncated = False
    limited: str | None = None
    dims: list[tuple[int, int]] = []
    hits = _Hits()
    entries_left, values_left = MAX_TIFF_ENTRIES, MAX_TIFF_VALUES
    # Many IFDs can point at the same bytes: collect, merge, then search once.
    text_ranges: dict[str, list[tuple[int, int]]] = {}
    visited: set[int] = set()
    stack: list[tuple[int, bool]] = [(first, True)]  # (offset, follow its next pointer)
    while stack:
        offset, chained = stack.pop()
        if offset in visited:
            problem = problem or f"TIFF IFD at offset {offset} is referenced again (an IFD loop)"
            continue
        if len(visited) >= MAX_TIFF_IFDS or len(stack) > MAX_TIFF_IFDS:
            limited = f"TIFF has more than {MAX_TIFF_IFDS} IFDs; only the first were checked"
            break
        visited.add(offset)
        ifd = read_tiff_ifd(data, endian, big, offset, entries_left)
        if ifd is None:
            limited = f"TIFF has more than {MAX_TIFF_ENTRIES:,} IFD entries; only part was checked"
            break
        if isinstance(ifd, str):
            problem = problem or ifd
            truncated = True
            continue
        entries_left -= ifd.entry_count
        if ifd.problem is not None:
            problem = problem or ifd.problem
            truncated = True
        end = max(end, ifd.end)
        for entry in ifd.entries.values():
            if entry.pos >= 0 and entry.size > inline:
                end = max(end, entry.pos + entry.size)
        if chained and ifd.next_offset:
            stack.append((ifd.next_offset, True))
        for tag in _TIFF_CHAINED_POINTERS + _TIFF_SINGLE_POINTERS:
            pointer = ifd.entries.get(tag)
            if pointer is not None:
                values = tiff_ints(data, endian, pointer, min(values_left, MAX_TIFF_IFDS))
                values_left -= len(values)
                stack.extend((v, tag in _TIFF_CHAINED_POINTERS) for v in values if v)
        for offsets_tag, counts_tag, what in _TIFF_DATA_TAGS:
            offsets_entry = ifd.entries.get(offsets_tag)
            counts_entry = ifd.entries.get(counts_tag)
            if offsets_entry is None and counts_entry is None:
                continue
            offsets = tiff_ints(data, endian, offsets_entry, values_left) if offsets_entry else []
            values_left -= len(offsets)
            counts = tiff_ints(data, endian, counts_entry, values_left) if counts_entry else []
            values_left -= len(counts)
            if len(offsets) != len(counts):
                problem = problem or (
                    f"TIFF {what} offsets and byte counts disagree "
                    f"({len(offsets)} vs {len(counts)})"
                )
            for at, length in zip(offsets, counts, strict=False):
                if at + length > n:
                    problem = (
                        problem or f"TIFF {what} data at offset {at} runs past the end of the file"
                    )
                    truncated = True
                    break
                end = max(end, at + length)
        width_entry, height_entry = ifd.entries.get(256), ifd.entries.get(257)
        if width_entry is not None and height_entry is not None:
            w = tiff_ints(data, endian, width_entry, 1)
            h = tiff_ints(data, endian, height_entry, 1)
            if w and h:
                dims.append((w[0], h[0]))
        for tag, name in _TIFF_TEXT_TAGS.items():
            text = ifd.entries.get(tag)
            if text is not None and text.pos >= 0:
                text_ranges.setdefault(name, []).append((text.pos, text.pos + text.size))
        if values_left <= 0:
            limited = f"TIFF has more than {MAX_TIFF_VALUES:,} offset values; only part was checked"
            break
    for name, ranges in text_ranges.items():
        for start, stop in _merge_ranges(ranges):
            hits.text(f"tiff {name} tag", start, data[start:stop], False)
    return ContainerScan(
        None if truncated else end,
        problem,
        "TIFF writers can leave unreferenced bytes after the last structure",
        hits.as_list(),
        dims,
        limited,
    )


# --- HEIF / AVIF (ISO base media file format) ------------------------------------

_HEIF_BRANDS = frozenset({b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs"})
_AVIF_BRANDS = frozenset({b"avif", b"avis"})
_MIAF_BRANDS = frozenset({b"mif1", b"msf1", b"miaf"})
# Top-level box types a HEIF/AVIF file can hold. Anything else after the last
# valid box is not part of the image and is reported as trailing data.
_BMFF_TOP_LEVEL = frozenset(
    {b"ftyp", b"meta", b"mdat", b"moov", b"free", b"skip", b"uuid", b"pdin", b"moof"}
    | {b"mfra", b"styp", b"sidx", b"ssix", b"prft", b"emsg", b"wide", b"meco", b"idat"}
    | {b"jumb", b"udta"}
)
# Container box -> bytes between its header and its first child box.
_BMFF_CHILDREN_AT = {
    b"meta": 4,
    b"iprp": 0,
    b"ipco": 0,
    b"dinf": 0,
    b"dref": 8,
    b"moov": 0,
    b"trak": 0,
    b"mdia": 0,
    b"minf": 0,
    b"edts": 0,
    b"grpl": 0,
}
MAX_BMFF_DEPTH = 16
MAX_BMFF_BOXES = 1 << 16
MAX_ILOC_EXTENTS = 1 << 16


def isobmff_image_kind(data: bytes) -> str | None:
    """ "heif" or "avif" when the ``ftyp`` box names an image brand, else None."""
    if len(data) < 16 or data[4:8] != b"ftyp":
        return None
    (size,) = struct.unpack_from(">I", data, 0)
    if size < 16:
        return None
    major = data[8:12]
    stop = min(size, len(data), 16 + 4 * 256)
    compatible = {data[i : i + 4] for i in range(16, stop - 3, 4)}
    if major in _AVIF_BRANDS:
        return "avif"
    if major in _HEIF_BRANDS:
        return "heif"
    if compatible & _AVIF_BRANDS:
        return "avif"
    if major in _MIAF_BRANDS or compatible & (_HEIF_BRANDS | _MIAF_BRANDS):
        return "heif"
    return None


def _read_box(data: bytes, offset: int, limit: int) -> tuple[bytes, int, int] | str:
    """(type, payload start, end) of the box at ``offset``, or why it cannot be read."""
    if offset + 8 > limit:
        return "short"
    size, btype = struct.unpack_from(">I4s", data, offset)
    header = 8
    if size == 1:
        if offset + 16 > limit:
            return "short"
        (size,) = struct.unpack_from(">Q", data, offset + 8)
        header = 16
    elif size == 0:
        size = limit - offset
    if size < header:
        return "bad size"
    if offset + size > limit:
        return "overrun"
    return bytes(btype), offset + header, offset + int(size)


def _uint(data: bytes, offset: int, size: int) -> int:
    return int.from_bytes(data[offset : offset + size], "big")


def _parse_infe(data: bytes, start: int, end: int) -> tuple[int, bytes, bytes] | None:
    """(item id, item type, MIME content type) of an ``infe`` box, version 2 or 3."""
    version = data[start] if start < end else 0
    if version not in (2, 3):
        return None
    p = start + 4
    id_size = 2 if version == 2 else 4
    if p + id_size + 6 > end:
        return None
    item_id = _uint(data, p, id_size)
    p += id_size + 2  # protection index
    item_type = data[p : p + 4]
    p += 4
    name_end = data.find(b"\x00", p, end)
    content_type = b""
    if item_type == b"mime" and name_end >= 0:
        type_end = data.find(b"\x00", name_end + 1, end)
        content_type = data[name_end + 1 : type_end if type_end >= 0 else end]
    return item_id, item_type, content_type


def _parse_iloc(data: bytes, start: int, end: int) -> tuple[list[tuple[int, int, int, int]], bool]:
    """([(item id, construction method, offset, length)], budget exhausted)."""
    out: list[tuple[int, int, int, int]] = []
    if start + 8 > end:
        return out, False
    version = data[start]
    offset_size, length_size = data[start + 4] >> 4, data[start + 4] & 15
    base_size = data[start + 5] >> 4
    index_size = data[start + 5] & 15 if version in (1, 2) else 0
    if any(s not in (0, 4, 8) for s in (offset_size, length_size, base_size, index_size)):
        return out, False
    p = start + 6
    count_size = 4 if version == 2 else 2
    if p + count_size > end:
        return out, False
    item_count = _uint(data, p, count_size)
    p += count_size
    id_size = 4 if version == 2 else 2
    for _ in range(item_count):
        head = id_size + (2 if version in (1, 2) else 0) + 2 + base_size + 2
        if p + head > end:
            return out, False
        item_id = _uint(data, p, id_size)
        p += id_size
        method = 0
        if version in (1, 2):
            method = _uint(data, p, 2) & 0x0F
            p += 2
        reference = _uint(data, p, 2)
        base = _uint(data, p + 2, base_size)
        p += 2 + base_size
        extent_count = _uint(data, p, 2)
        p += 2
        for _ in range(extent_count):
            step = index_size + offset_size + length_size
            if p + step > end:
                return out, False
            if len(out) >= MAX_ILOC_EXTENTS:
                return out, True
            offset = _uint(data, p + index_size, offset_size)
            length = _uint(data, p + index_size + offset_size, length_size)
            p += step
            # A data reference other than 0 points at another file.
            out.append((item_id, method if reference == 0 else -1, base + offset, length))
    return out, False


def _scan_isobmff(data: bytes, kind: str) -> ContainerScan:
    """Walk top-level boxes, then nested metadata boxes, with depth and count limits."""
    label = kind.upper()
    n = len(data)
    hits = _Hits()
    dims: list[tuple[int, int]] = []
    problem: str | None = None
    limited: str | None = None
    items: dict[int, tuple[bytes, bytes]] = {}
    extents: list[tuple[int, int, int, int]] = []
    stack: list[tuple[int, int, int, bytes]] = []  # (start, limit, depth, parent type)
    boxes = 0

    end: int | None = n
    offset = 0
    while offset < n:
        box = _read_box(data, offset, n)
        btype = data[offset + 4 : offset + 8]
        if isinstance(box, str) or btype not in _BMFF_TOP_LEVEL:
            if not isinstance(box, str) or box == "short" or btype not in _BMFF_TOP_LEVEL:
                end = offset  # bytes that are not a box of this format
            else:
                name = btype.decode("ascii")
                problem = (
                    f"{label} '{name}' box at offset {offset} runs past the end of the file; "
                    "the file may be truncated"
                )
                end = None
            break
        _, payload_start, box_end = box
        boxes += 1
        if btype != b"mdat":  # compressed image data is never scanned
            region = f"{kind} {btype.decode('ascii')} box"
            hits.text(region, payload_start, data[payload_start:box_end], False)
        if btype in _BMFF_CHILDREN_AT:
            stack.append((payload_start + _BMFF_CHILDREN_AT[btype], box_end, 1, btype))
        offset = box_end

    while stack and limited is None:
        pos, limit, depth, parent = stack.pop()
        while pos < limit:
            box = _read_box(data, pos, limit)
            if isinstance(box, str):
                if box != "short":
                    problem = problem or (
                        f"{label} box at offset {pos} runs past the end of its "
                        f"'{parent.decode('ascii', 'replace')}' box"
                    )
                break
            btype, payload_start, box_end = box
            boxes += 1
            if boxes > MAX_BMFF_BOXES:
                limited = f"{label} has more than {MAX_BMFF_BOXES:,} boxes; only part was checked"
                break
            child_at: int | None = None
            if btype == b"ispe" and box_end - payload_start >= 12:
                w, h = struct.unpack_from(">II", data, payload_start + 4)
                dims.append((w, h))
            elif btype == b"infe":
                info = _parse_infe(data, payload_start, box_end)
                if info is not None:
                    items[info[0]] = (info[1], info[2])
            elif btype == b"iloc":
                found, exhausted = _parse_iloc(data, payload_start, box_end)
                extents.extend(found[: MAX_ILOC_EXTENTS - len(extents)])
                if exhausted:
                    limited = f"{label} item table is too large; only part was checked"
            elif btype == b"iinf" and box_end - payload_start >= 6:
                child_at = payload_start + 4 + (2 if data[payload_start] == 0 else 4)
            elif btype in _BMFF_CHILDREN_AT and btype != b"meta":
                child_at = payload_start + _BMFF_CHILDREN_AT[btype]
            if child_at is not None:
                if depth >= MAX_BMFF_DEPTH:
                    limited = f"{label} boxes nest deeper than {MAX_BMFF_DEPTH}; not all were read"
                else:
                    stack.append((child_at, box_end, depth + 1, btype))
            pos = box_end

    item_ranges: dict[str, list[tuple[int, int]]] = {}
    for item_id, method, at, length in extents:
        if method != 0 or length == 0:
            continue  # stored in idat (inside meta, scanned above) or another file
        if at + length > n:
            problem = problem or f"{label} item {item_id} data lies outside the file"
            end = None
            continue
        item_type, content_type = items.get(item_id, (b"", b""))
        if item_type == b"Exif":
            item_ranges.setdefault("Exif", []).append((at, at + length))
        elif item_type == b"mime":
            what = "XMP" if b"xml" in content_type.lower() else "mime"
            item_ranges.setdefault(what, []).append((at, at + length))
    # Extents may repeat or overlap (even cover the whole file many times):
    # merge them so each byte is searched at most once per item kind.
    for what, ranges in item_ranges.items():
        for start, stop in _merge_ranges(ranges):
            hits.text(f"{kind} {what} item", start, data[start:stop], False)
    return ContainerScan(end, problem, None, hits.as_list(), dims, limited)


def scan_container(data: bytes, kind: str | None = None) -> ContainerScan | None:
    """Structure scan for GIF, WebP, BMP, ICO/CUR, TIFF and HEIF/AVIF."""
    kind = kind or container_of(data)
    if kind == "gif":
        return _scan_gif(data)
    if kind == "webp":
        return _scan_webp(data)
    if kind == "bmp":
        return _scan_bmp(data)
    if kind in ("ico", "cur"):
        return _scan_ico(data, kind)
    if kind == "tiff":
        return _scan_tiff(data)
    if kind in ("heif", "avif"):
        return _scan_isobmff(data, kind)
    return None


# --- container identity and dimensions ---------------------------------------


def container_of(data: bytes) -> str | None:
    if data.startswith(PNG_SIGNATURE):
        return "png"
    if data.startswith(JPEG_SOI):
        return "jpeg"
    if data[:6] in GIF_SIGNATURES:
        return "gif"
    if is_webp(data):
        return "webp"
    if tiff_header(data) is not None:
        return "tiff"
    if is_bmp(data):
        return "bmp"
    return ico_kind(data) or isobmff_image_kind(data)


def image_end_offset(data: bytes) -> int | None:
    kind = container_of(data)
    if kind == "png":
        return png_end_offset(data)
    if kind == "jpeg":
        return jpeg_end_offset(data)
    scan = scan_container(data, kind) if kind is not None else None
    return scan.end if scan is not None else None


def exif_orientation(data: bytes, png: PngLayout | None = None) -> int | None:
    """EXIF Orientation of a JPEG (APP1 before the scan), PNG (``eXIf``) or WebP (EXIF).

    ``png`` is the PNG layout when the caller already has it.
    """
    kind = container_of(data)
    if kind == "jpeg":
        for seg in jpeg_layout(data).before_scan():
            if seg.marker == 0xE1:
                value = orientation_from_app1(data[seg.payload_start : seg.end])
                if value is not None:
                    return value
    elif kind == "png":
        for chunk in (png or png_layout(data)).chunks:
            if chunk.ctype == b"eXIf":
                return orientation_from_tiff(data[chunk.data_start : chunk.data_end])
    elif kind == "webp":
        tiff = webp_exif_tiff(data)
        return orientation_from_tiff(tiff) if tiff is not None else None
    return None


def declared_dimensions(data: bytes) -> list[tuple[int, int]]:
    """Every (width, height) the container declares, without decoding pixels."""
    kind = container_of(data)
    if kind == "png":
        return png_dimensions(data, png_layout(data))
    if kind == "jpeg":
        dims: list[tuple[int, int]] = []
        for seg in jpeg_layout(data).segments:
            if seg.marker in _JPEG_SOF and seg.end - seg.payload_start >= 5:
                h, w = struct.unpack_from(">HH", data, seg.payload_start + 1)
                dims.append((w, h))
        return dims
    if kind == "gif":
        return gif_layout(data).dimensions
    scan = scan_container(data, kind) if kind is not None else None
    return scan.dimensions if scan is not None else []


# --- signature sniffing -----------------------------------------------------

# Signatures distinctive enough to search for anywhere in a region.
_SIGNATURES_ANYWHERE: tuple[tuple[str, bytes], ...] = (
    ("zip", b"PK\x03\x04"),
    ("pdf", b"%PDF-"),
    ("elf", b"\x7fELF"),
    ("rar", b"Rar!\x1a\x07"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("gzip", b"\x1f\x8b\x08"),
)
# Short signatures: only meaningful at the very start of a region.
_SIGNATURES_AT_START: tuple[tuple[str, bytes], ...] = (
    ("pe", b"MZ"),
    ("macho", b"\xfe\xed\xfa\xce"),
    ("macho", b"\xfe\xed\xfa\xcf"),
    ("macho", b"\xce\xfa\xed\xfe"),
    ("macho", b"\xcf\xfa\xed\xfe"),
    ("java_class_or_macho_fat", b"\xca\xfe\xba\xbe"),
)
# Textual markers, matched case-insensitively.
_TEXT_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("php", b"<?php"),
    ("script", b"<script"),
    ("iframe", b"<iframe"),
    ("html", b"<html"),
)
_SHEBANG = b"#!/"


def sniff_binary_signatures(region: bytes, *, compressed: bool = False) -> list[tuple[str, int]]:
    """(kind, offset in region) for the first hit of each known file signature.

    ``compressed`` marks a region known to hold compressed image or video data
    (appended JPEG images, motion-photo video). There a 3-byte signature would
    match by chance, so signatures shorter than 4 bytes count only at the start.
    """
    hits: list[tuple[str, int]] = []
    for kind, magic in _SIGNATURES_AT_START:
        if region.startswith(magic):
            hits.append((kind, 0))
    for kind, magic in _SIGNATURES_ANYWHERE:
        if compressed and len(magic) < 4:
            at = 0 if region.startswith(magic) else -1
        else:
            at = region.find(magic)
        if at >= 0:
            hits.append((kind, at))
    return hits


def sniff_text_markers(region: bytes) -> list[tuple[str, int]]:
    """(kind, offset) for script/markup markers; a shebang only at the start."""
    hits: list[tuple[str, int]] = []
    if region.startswith(_SHEBANG):
        hits.append(("shebang", 0))
    lowered = region.lower()  # bytes.lower is ASCII-only and length-preserving
    for kind, marker in _TEXT_MARKERS:
        at = lowered.find(marker)
        if at >= 0:
            hits.append((kind, at))
    return hits


def find_polyglot_zip_eocd(data: bytes) -> int | None:
    """Offset of a ZIP end-of-central-directory record that closes the file.

    A ZIP reader locates an archive from its end. A record whose comment ends
    exactly at EOF and whose central directory fits before it means a ZIP
    reader will open this file as an archive (a polyglot).
    """
    n = len(data)
    low = max(0, n - 65_557)  # 22-byte record + maximum 65,535-byte comment
    pos = data.rfind(b"PK\x05\x06", low)
    while pos >= 0:
        if pos + 22 <= n:
            cd_size, cd_offset, comment_len = struct.unpack_from("<IIH", data, pos + 12)
            if pos + 22 + comment_len == n and cd_offset + cd_size <= pos:
                return pos
        pos = data.rfind(b"PK\x05\x06", low, pos)
    return None


_NON_IMAGE_TYPES = frozenset(
    {"zip", "pdf", "pe", "elf", "macho", "java_class_or_macho_fat", "rar", "7z", "gzip"}
    | {"html", "php", "script"}
)


def is_non_image_type(kind: str) -> bool:
    return kind in _NON_IMAGE_TYPES


def sniff_file_type(data: bytes) -> str:
    """Best-effort type of a whole file from its leading bytes."""
    kind = container_of(data)
    if kind is not None:
        return kind
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(b"%PDF-"):
        return "pdf"
    for kind, magic in _SIGNATURES_AT_START:
        if data.startswith(magic):
            return kind
    for kind, magic in _SIGNATURES_ANYWHERE:
        if data.startswith(magic):
            return kind
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith(b"<") and svg_is_root(data[:65536].decode("utf-8", "replace")):
        return "svg"
    if head.startswith(b"#!"):
        return "script"
    if head.startswith(b"<?php"):
        return "php"
    if head.startswith((b"<!doctype html", b"<html")):
        return "html"
    if head.startswith(b"<script"):
        return "script"
    return "unknown"


# --- SVG --------------------------------------------------------------------
#
# Detection, the strip and the proof share the definitions below. The strip
# works on text with regexes; the proof works on the parsed tree. Both name
# exactly the same things:
#
# * elements: ``script`` and ``metadata`` in the SVG namespace (or in no
#   namespace), ``script`` in the XHTML namespace, ``xmpmeta`` in the XMP
#   namespace. Names are case-sensitive, as XML is.
# * attributes: a closed list of real event-handler names, without a prefix;
#   ``href`` / ``xlink:href`` whose value is a ``javascript:`` or
#   ``data:text/html`` URL.
#
# The regex strip cannot see namespaces. If it removes an element the proof
# does not recognise (for example ``<metadata>`` inside XHTML content), the
# trees differ and the clean is rejected.

SVG_NS = "http://www.w3.org/2000/svg"
XHTML_NS = "http://www.w3.org/1999/xhtml"
XLINK_NS = "http://www.w3.org/1999/xlink"
XMP_NS = "adobe:ns:meta/"

# Event-handler content attributes from the HTML and SVG specifications.
# Anything not listed (e.g. ``onion``) is ordinary data and is kept.
SVG_EVENT_HANDLER_ATTRIBUTES = frozenset(
    [
        "onabort",
        "onactivate",
        "onafterprint",
        "onanimationcancel",
        "onanimationend",
        "onanimationiteration",
        "onanimationstart",
        "onauxclick",
        "onbeforecopy",
        "onbeforecut",
        "onbeforeinput",
        "onbeforematch",
        "onbeforepaste",
        "onbeforeprint",
        "onbeforetoggle",
        "onbeforeunload",
        "onbegin",
        "onblur",
        "oncancel",
        "oncanplay",
        "oncanplaythrough",
        "onchange",
        "onclick",
        "onclose",
        "oncommand",
        "oncontentvisibilityautostatechange",
        "oncontextlost",
        "oncontextmenu",
        "oncontextrestored",
        "oncopy",
        "oncuechange",
        "oncut",
        "ondblclick",
        "ondrag",
        "ondragend",
        "ondragenter",
        "ondragexit",
        "ondragleave",
        "ondragover",
        "ondragstart",
        "ondrop",
        "ondurationchange",
        "onemptied",
        "onend",
        "onended",
        "onerror",
        "onfocus",
        "onfocusin",
        "onfocusout",
        "onformdata",
        "onfullscreenchange",
        "onfullscreenerror",
        "ongotpointercapture",
        "onhashchange",
        "oninput",
        "oninvalid",
        "onkeydown",
        "onkeypress",
        "onkeyup",
        "onlanguagechange",
        "onload",
        "onloadeddata",
        "onloadedmetadata",
        "onloadend",
        "onloadstart",
        "onlostpointercapture",
        "onmessage",
        "onmessageerror",
        "onmousedown",
        "onmouseenter",
        "onmouseleave",
        "onmousemove",
        "onmouseout",
        "onmouseover",
        "onmouseup",
        "onmousewheel",
        "onoffline",
        "ononline",
        "onpagehide",
        "onpagereveal",
        "onpageshow",
        "onpageswap",
        "onpaste",
        "onpause",
        "onplay",
        "onplaying",
        "onpointercancel",
        "onpointerdown",
        "onpointerenter",
        "onpointerleave",
        "onpointermove",
        "onpointerout",
        "onpointerover",
        "onpointerrawupdate",
        "onpointerup",
        "onpopstate",
        "onprogress",
        "onratechange",
        "onrejectionhandled",
        "onrepeat",
        "onreset",
        "onresize",
        "onscroll",
        "onscrollend",
        "onscrollsnapchange",
        "onscrollsnapchanging",
        "onsearch",
        "onsecuritypolicyviolation",
        "onseeked",
        "onseeking",
        "onselect",
        "onselectionchange",
        "onselectstart",
        "onshow",
        "onslotchange",
        "onstalled",
        "onstorage",
        "onsubmit",
        "onsuspend",
        "onsvgabort",
        "onsvgerror",
        "onsvgload",
        "onsvgresize",
        "onsvgscroll",
        "onsvgunload",
        "onsvgzoom",
        "ontimeupdate",
        "ontoggle",
        "ontouchcancel",
        "ontouchend",
        "ontouchmove",
        "ontouchstart",
        "ontransitioncancel",
        "ontransitionend",
        "ontransitionrun",
        "ontransitionstart",
        "onunhandledrejection",
        "onunload",
        "onvolumechange",
        "onwaiting",
        "onwebkitanimationend",
        "onwebkitanimationiteration",
        "onwebkitanimationstart",
        "onwebkittransitionend",
        "onwheel",
        "onzoom",
    ]
)

_DOCTYPE = re.compile(r"<!DOCTYPE", re.IGNORECASE)
_ENTITY = re.compile(r"<!ENTITY", re.IGNORECASE)
# A declaration whose literal value is quoted and holds no "<". A value with
# "<" does not match, so it is counted as not simple.
_ENTITY_DECL = re.compile(
    r"<!ENTITY\s++(%\s++)?[^\s\"'>]++\s++"
    r"(?:(SYSTEM|PUBLIC)\b|\"([^\"<]*+)\"|'([^'<]*+)')",
    re.IGNORECASE,
)


def svg_root_present(text: str) -> bool:
    """``<svg`` within 4 KiB after an optional BOM, XML declaration, comments, doctype."""
    pos = _svg_prolog_end(text)
    return pos is not None and "<svg" in text[pos : pos + 4096].lower()


_SVG_ROOT = re.compile(r"<(?:[A-Za-z_][\w.\-]*:)?svg(?=[\s/>])")


def svg_is_root(text: str) -> bool:
    """The first element after the prolog is ``svg`` (optionally prefixed).

    Stricter than ``svg_root_present``: an HTML page or Markdown file with an
    inline ``<svg>`` is not an SVG document.
    """
    pos = _svg_prolog_end(text)
    return pos is not None and _SVG_ROOT.match(text, pos) is not None


def _svg_prolog_end(text: str) -> int | None:
    """Offset after a BOM, XML declaration, comments and doctype; None if one is unclosed."""
    pos = 1 if text.startswith("\ufeff") else 0
    n = len(text)
    while True:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if text.startswith("<?", pos):
            close = text.find("?>", pos)
            if close < 0:
                return None
            pos = close + 2
        elif text.startswith("<!--", pos):
            close = text.find("-->", pos)
            if close < 0:
                return None
            pos = close + 3
        elif _DOCTYPE.match(text, pos):
            gt = text.find(">", pos)
            if gt < 0:
                return None
            # Only a "[" inside this declaration opens an internal subset.
            bracket = text.find("[", pos, gt)
            if bracket >= 0:
                end_subset = text.find("]", bracket)
                gt = text.find(">", end_subset) if end_subset >= 0 else -1
                if gt < 0:
                    return None
            pos = gt + 1
        else:
            return pos


def svg_declares_entities(text: str) -> bool:
    """A DOCTYPE with ``<!ENTITY``: the clean refuses such files."""
    doctype = _DOCTYPE.search(text)
    return doctype is not None and _ENTITY.search(text, doctype.end()) is not None


def svg_entity_risk(text: str) -> str | None:
    """None without entities; ``simple_text_entities`` if every entity is an
    internal general entity whose value is plain text (no ``&``, ``%``, ``<``),
    as older Illustrator exports use; otherwise ``expansion_or_external``."""
    doctype = _DOCTYPE.search(text)
    if doctype is None:
        return None
    total = len(_ENTITY.findall(text, doctype.end()))
    if total == 0:
        return None
    decls = list(_ENTITY_DECL.finditer(text, doctype.end()))
    if len(decls) != total:
        return "expansion_or_external"
    for decl in decls:
        value = decl.group(3) if decl.group(3) is not None else decl.group(4)
        if decl.group(1) or decl.group(2) or value is None or any(c in value for c in "&%<"):
            return "expansion_or_external"
    return "simple_text_entities"


# Attribute list of a start tag: quoted values may not contain "<" (as in
# XML); unquoted values are tolerated. Possessive quantifiers keep every
# pattern here linear on hostile input.
_ATTRS_BODY = r"(?:\"[^\"<]*+\"|'[^'<]*+'|[^<>\"'])*+"
_PREFIX = r"(?:[\w.\-]++:)?"
_NAME_END = r"(?=[\s/>])"

_TAG = re.compile(r"<([A-Za-z_][\w:.\-]*+)(" + _ATTRS_BODY + r")>")
_ATTR = re.compile(r"(?<!\s)(\s++)([^\s=/>\"']++)(?:\s*+=\s*+(\"[^\"]*+\"|'[^']*+'|[^\s>\"']++))?")
_CTRL_AND_SPACE = re.compile(r"[\x00-\x20\x7f]+")
_EXTERNAL_PREFIXES = ("http:", "https:", "//")
_HREF_NAMES = frozenset({"href", "xlink:href", "{" + XLINK_NS + "}href"})


def _open_tag(name: str) -> re.Pattern[str]:
    return re.compile("<" + name + _NAME_END + _ATTRS_BODY + ">")


def _close_tag(name: str) -> re.Pattern[str]:
    return re.compile("</" + name + r"\s*+>")


# Element removals done by the strip: (open, close) pattern pairs.
_SCRIPT_START = re.compile("<" + _PREFIX + "script" + _NAME_END)
_SCRIPT = (_open_tag(_PREFIX + "script"), _close_tag(_PREFIX + "script"))
_METADATA = (_open_tag("metadata"), _close_tag("metadata"))
_XMPMETA = (_open_tag("x:xmpmeta"), _close_tag("x:xmpmeta"))
_XPACKET = (re.compile(r"<\?xpacket(?=[\s?])"), re.compile(r"\?>"))

_FLAG_ONLY: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("iframe", re.compile("<" + _PREFIX + "iframe" + _NAME_END)),
    ("embed", re.compile("<" + _PREFIX + "embed" + _NAME_END)),
    ("object", re.compile("<" + _PREFIX + "object" + _NAME_END)),
)
_FOREIGN_OBJECT = re.compile("<" + _PREFIX + "foreignObject" + _NAME_END)
_CSS_EXTERNAL = (
    re.compile(r"url\(\s*+[\"']?\s*+(?:https?:|//)", re.IGNORECASE),
    # ``@import url(...)`` is already counted by the url() pattern.
    re.compile(r"@import\s++[\"']\s*+(?:https?:|//)", re.IGNORECASE),
)

#: Active-content kinds ``strip_svg_active_content`` removes.
SVG_REMOVABLE_ACTIVE = frozenset(
    {"script_element", "event_handler_attribute", "javascript_url", "data_html_url"}
)


def svg_strip_removes_element(tag: str) -> bool:
    """True for a parsed element tag (``{ns}local``) the SVG clean removes."""
    namespace, _, local = tag[1:].partition("}") if tag.startswith("{") else ("", "", tag)
    if local in ("script", "metadata") and namespace in (SVG_NS, ""):
        return True
    return (local == "script" and namespace == XHTML_NS) or (
        local == "xmpmeta" and namespace == XMP_NS
    )


def _url_value(value: str, *, raw: bool) -> str:
    """Value as a browser would read a URL: refs decoded, controls/whitespace dropped."""
    decoded = html.unescape(value) if raw else value
    return _CTRL_AND_SPACE.sub("", decoded).lower()


def active_attribute_kind(name: str, value: str, *, raw: bool) -> str | None:
    """Kind of active content an attribute carries, or None.

    ``raw`` is True for source text (``name`` as written, entity references
    still encoded) and False for a parsed attribute (``name`` in ``{ns}local``
    form, value already decoded).
    """
    if ":" not in name and "{" not in name and name.lower() in SVG_EVENT_HANDLER_ATTRIBUTES:
        return "event_handler_attribute"
    if name in _HREF_NAMES:
        url = _url_value(value, raw=raw)
        if url.startswith("javascript:"):
            return "javascript_url"
        if url.startswith("data:text/html"):
            return "data_html_url"
    return None


def _unquote(value: str | None) -> str:
    if value is None:
        return ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _remove_elements(text: str, pair: tuple[re.Pattern[str], re.Pattern[str]]) -> tuple[str, int]:
    """Remove each element matched by ``pair`` (open/self-closing tag, close tag).

    Linear: when no close tag follows, nothing after it can close either, so
    the scan stops and leaves the rest for the proof to judge.
    """
    opener, closer = pair
    out: list[str] = []
    pos = 0
    count = 0
    while True:
        opening = opener.search(text, pos)
        if opening is None:
            break
        if opening.group(0).endswith("/>"):
            end = opening.end()
        else:
            closing = closer.search(text, opening.end())
            if closing is None:
                break
            end = closing.end()
        out.append(text[pos : opening.start()])
        pos = end
        count += 1
    out.append(text[pos:])
    return "".join(out), count


def strip_svg_metadata_blocks(text: str) -> tuple[str, int]:
    """Remove ``<metadata>``, ``<x:xmpmeta>`` and ``<?xpacket?>`` blocks."""
    removed = 0
    for pair in (_METADATA, _XMPMETA, _XPACKET):
        text, count = _remove_elements(text, pair)
        removed += count
    return text, removed


@dataclass
class SvgScan:
    active: dict[str, int] = field(default_factory=dict)
    foreign_objects: int = 0
    external_references: int = 0
    entity_risk: str | None = None

    @property
    def declares_entities(self) -> bool:
        return self.entity_risk is not None


def scan_svg(text: str) -> SvgScan:
    scan = SvgScan(entity_risk=svg_entity_risk(text))

    def bump(kind: str, by: int = 1) -> None:
        if by:
            scan.active[kind] = scan.active.get(kind, 0) + by

    bump("script_element", len(_SCRIPT_START.findall(text)))
    for kind, pattern in _FLAG_ONLY:
        bump(kind, len(pattern.findall(text)))
    scan.foreign_objects = len(_FOREIGN_OBJECT.findall(text))
    for tag in _TAG.finditer(text):
        for attr in _ATTR.finditer(tag.group(2)):
            name, value = attr.group(2), _unquote(attr.group(3))
            attr_kind = active_attribute_kind(name, value, raw=True)
            if attr_kind:
                bump(attr_kind)
            elif name.rsplit(":", 1)[-1] in ("href", "src") and _url_value(
                value, raw=True
            ).startswith(_EXTERNAL_PREFIXES):
                scan.external_references += 1
    for pattern in _CSS_EXTERNAL:
        scan.external_references += len(pattern.findall(text))
    return scan


def strip_svg_active_content(text: str) -> tuple[str, dict[str, int]]:
    """Remove script elements, event-handler attributes and script URLs.

    Returns (new_text, removed counts by kind). foreignObject, iframe, embed,
    object and external references are reported by the inspector, not removed.
    """
    counts: dict[str, int] = {}
    text, scripts = _remove_elements(text, _SCRIPT)
    if scripts:
        counts["script_element"] = scripts

    def clean_attr(attr: re.Match[str]) -> str:
        kind = active_attribute_kind(attr.group(2), _unquote(attr.group(3)), raw=True)
        if kind is None:
            return attr.group(0)
        counts[kind] = counts.get(kind, 0) + 1
        return ""

    def clean_tag(tag: re.Match[str]) -> str:
        return "<" + tag.group(1) + _ATTR.sub(clean_attr, tag.group(2)) + ">"

    return _TAG.sub(clean_tag, text), counts
