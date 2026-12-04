"""Structure checks for WebP, GIF metadata, BMP, ICO/CUR, TIFF and HEIF/AVIF."""

from __future__ import annotations

import io
import random
import struct
import time
import zipfile
from pathlib import Path

import pytest

from conftest import _exif_app1_with_gps, build_png, png_chunk
from litmus.artifact import load_bytes
from litmus.image_structure import (
    MAX_PNG_CHUNKS,
    container_of,
    image_end_offset,
    scan_container,
    sniff_file_type,
)
from litmus.inspectors import FileMetadataInspector, ImageThreatInspector
from litmus.model import Finding, Severity, TransformationReport
from litmus.pipeline import TransformOptions, analyze, inspect, transform
from litmus.transform.file_strip import PNG_LIMIT_REFUSAL

PHP = b"<?php system($_GET['c']); ?>"

# --- fixture builders -----------------------------------------------------------


def build_zip(member: bytes = PHP) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("shell.php", member)
    return buf.getvalue()


def riff_chunk(fourcc: bytes, payload: bytes) -> bytes:
    pad = b"\x00" if len(payload) & 1 else b""
    return fourcc + struct.pack("<I", len(payload)) + payload + pad


def vp8l_payload(width: int = 1, height: int = 1) -> bytes:
    bits = (width - 1) | ((height - 1) << 14)
    return b"\x2f" + struct.pack("<I", bits) + b"\x00\x10\x07"  # header + fake bitstream


def vp8_payload(width: int = 1, height: int = 1) -> bytes:
    return b"\x10\x02\x00\x9d\x01\x2a" + struct.pack("<HH", width, height) + b"\x00" * 6


def vp8x_payload(flags: int, width: int = 1, height: int = 1) -> bytes:
    size = (width - 1).to_bytes(3, "little") + (height - 1).to_bytes(3, "little")
    return bytes([flags, 0, 0, 0]) + size


def build_webp(
    *,
    exif: bytes | None = None,
    xmp: bytes | None = None,
    icc: bytes | None = None,
    extended: bool = False,
    width: int = 1,
    height: int = 1,
    trailing: bytes = b"",
) -> bytes:
    if extended or exif is not None or xmp is not None or icc is not None:
        flags = (0x20 if icc else 0) | (0x08 if exif is not None else 0)
        flags |= 0x04 if xmp is not None else 0
        chunks = [riff_chunk(b"VP8X", vp8x_payload(flags, width, height))]
        if icc is not None:
            chunks.append(riff_chunk(b"ICCP", icc))
        chunks.append(riff_chunk(b"VP8L", vp8l_payload(width, height)))
        if exif is not None:
            chunks.append(riff_chunk(b"EXIF", exif))
        if xmp is not None:
            chunks.append(riff_chunk(b"XMP ", xmp))
    else:
        chunks = [riff_chunk(b"VP8L", vp8l_payload(width, height))]
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body + trailing


def build_lossy_webp(width: int = 1, height: int = 1) -> bytes:
    body = b"WEBP" + riff_chunk(b"VP8 ", vp8_payload(width, height))
    return b"RIFF" + struct.pack("<I", len(body)) + body


def build_animated_webp(frames: int = 2) -> bytes:
    chunks = [riff_chunk(b"VP8X", vp8x_payload(0x02, 2, 2))]
    chunks.append(riff_chunk(b"ANIM", b"\x00\x00\x00\x00\x00\x00"))  # background, loop count
    for i in range(frames):
        frame = b"\x00" * 6 + (1).to_bytes(3, "little") * 2 + b"\x64\x00\x00\x00"
        chunks.append(riff_chunk(b"ANMF", frame + riff_chunk(b"VP8L", vp8l_payload(2, 2 + i))))
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def gif_sub_blocks(payload: bytes) -> bytes:
    out = b"".join(
        bytes([len(payload[i : i + 255])]) + payload[i : i + 255]
        for i in range(0, len(payload), 255)
    )
    return out + b"\x00"


def gif_comment(text: bytes) -> bytes:
    return b"\x21\xfe" + gif_sub_blocks(text)


def gif_application(identifier: bytes, payload: bytes) -> bytes:
    return b"\x21\xff\x0b" + identifier + gif_sub_blocks(payload)


NETSCAPE_LOOP = gif_application(b"NETSCAPE2.0", b"\x01\x00\x00")


def gif_frame(width: int = 1, height: int = 1) -> bytes:
    gce = b"\x21\xf9\x04\x00\x0a\x00\x00\x00"
    descriptor = b"\x2c" + struct.pack("<HHHHB", 0, 0, width, height, 0)
    return gce + descriptor + b"\x02\x02\x44\x01\x00"


def build_gif(*blocks: bytes, frames: int = 1, trailing: bytes = b"") -> bytes:
    header = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0)
    gct = b"\x00\x00\x00\xff\xff\xff"
    return header + gct + b"".join(blocks) + gif_frame() * frames + b"\x3b" + trailing


def build_bmp(
    *,
    width: int = 2,
    height: int = 2,
    gap: bytes = b"",
    trailing: bytes = b"",
    bf_size: int | None = None,
) -> bytes:
    stride = ((width * 24 + 31) // 32) * 4
    pixels = b"\x40" * (stride * abs(height))
    info = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    offset = 14 + len(info) + len(gap)
    size = offset + len(pixels) if bf_size is None else bf_size
    return b"BM" + struct.pack("<IHHI", size, 0, 0, offset) + info + gap + pixels + trailing


def build_v5_bmp_with_profile() -> bytes:
    """A BITMAPV5HEADER whose embedded ICC profile follows the pixel data."""
    width = height = 2
    pixels = b"\x40" * (8 * height)
    profile = b"\x00\x00\x00\x10ICCprofile"
    offset = 14 + 124
    info = bytearray(124)
    struct.pack_into("<IiiHHII", info, 0, 124, width, height, 1, 24, 0, len(pixels))
    struct.pack_into("<I", info, 56, 0x4D424544)  # 'MBED'
    struct.pack_into("<II", info, 112, 124 + len(pixels), len(profile))
    total = offset + len(pixels) + len(profile)
    return b"BM" + struct.pack("<IHHI", total, 0, 0, offset) + bytes(info) + pixels + profile


def dib_image(width: int = 16, height: int = 16) -> bytes:
    header = struct.pack("<IiiHHIIiiII", 40, width, height * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    return header + b"\x00" * (width * height * 4 + height * 4)


def build_ico(
    images: list[bytes] | None = None,
    *,
    kind: int = 1,
    gap: bytes = b"",
    trailing: bytes = b"",
) -> bytes:
    images = [build_png(), dib_image()] if images is None else images
    directory_end = 6 + 16 * len(images)
    entries, offset = b"", directory_end + len(gap)
    for image in images:
        entries += struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, len(image), offset)
        offset += len(image)
    head = struct.pack("<HHH", 0, kind, len(images))
    return head + entries + gap + b"".join(images) + trailing


def build_tiff(
    *,
    width: int = 2,
    height: int = 2,
    endian: str = "<",
    big: bool = False,
    description: bytes | None = None,
    xmp: bytes | None = None,
    extra_entries: list[tuple[int, int, int, bytes]] | None = None,
    strip_counts: list[int] | None = None,
    next_ifd: int | None = None,
    trailing: bytes = b"",
) -> bytes:
    """Header, one strip, out-of-line values, then IFD0 last (as many writers do)."""
    word = "Q" if big else "I"
    header_len = 16 if big else 8
    pixels = b"\x80" * (width * height)
    out = bytearray(b"\x00" * header_len + pixels)
    entries: list[tuple[int, int, int, bytes]] = [
        (256, 4, 1, struct.pack(endian + "I", width)),
        (257, 4, 1, struct.pack(endian + "I", height)),
        (258, 3, 1, struct.pack(endian + "H", 8)),
        (259, 3, 1, struct.pack(endian + "H", 1)),
        (262, 3, 1, struct.pack(endian + "H", 1)),
        (273, 4, 1, struct.pack(endian + "I", header_len)),
        (277, 3, 1, struct.pack(endian + "H", 1)),
        (278, 4, 1, struct.pack(endian + "I", height)),
    ]
    counts = strip_counts if strip_counts is not None else [len(pixels)]
    entries.append((279, 4, len(counts), struct.pack(f"{endian}{len(counts)}I", *counts)))
    if description is not None:
        entries.append((270, 2, len(description) + 1, description + b"\x00"))
    if xmp is not None:
        entries.append((700, 1, len(xmp), xmp))
    entries.extend(extra_entries or [])
    entries.sort()
    inline = 8 if big else 4
    fields: list[tuple[int, int, int, bytes]] = []
    for tag, ftype, count, value in entries:
        if len(value) > inline:
            at = len(out)
            out += value + (b"\x00" if len(value) & 1 else b"")
            value = struct.pack(endian + word, at)
        fields.append((tag, ftype, count, value.ljust(inline, b"\x00")))
    ifd_at = len(out)
    out += struct.pack(endian + ("Q" if big else "H"), len(fields))
    for tag, ftype, count, value in fields:
        out += struct.pack(endian + "HH" + word, tag, ftype, count) + value
    out += struct.pack(endian + word, ifd_at if next_ifd == -1 else (next_ifd or 0))
    order = b"II" if endian == "<" else b"MM"
    if big:
        out[:16] = order + struct.pack(endian + "HHHQ", 43, 8, 0, ifd_at)
    else:
        out[:8] = order + struct.pack(endian + "HI", 42, ifd_at)
    return bytes(out) + trailing


def box(btype: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + btype + payload


def full_box(btype: bytes, version: int, payload: bytes) -> bytes:
    return box(btype, bytes([version, 0, 0, 0]) + payload)


def build_heif(
    *,
    brand: bytes = b"heic",
    width: int = 64,
    height: int = 64,
    exif: bytes = b"\x00\x00\x00\x06Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08\x00\x00",
    xmp: bytes = b"<x:xmpmeta/>",
    image: bytes = b"\x00\x00\x00\x10hevc-bitstream..",
    trailing: bytes = b"",
    exif_length_extra: int = 0,
) -> bytes:
    """ftyp, meta (hdlr, pitm, iloc, iinf, iprp/ipco/ispe), mdat with three items."""
    codec = b"av01" if brand == b"avif" else b"hvc1"
    ftyp = box(b"ftyp", brand + b"\x00\x00\x00\x00" + b"mif1" + brand)
    hdlr = full_box(b"hdlr", 0, b"\x00" * 4 + b"pict" + b"\x00" * 13)
    pitm = full_box(b"pitm", 0, struct.pack(">H", 1))
    infes = [
        full_box(b"infe", 2, struct.pack(">HH", 1, 0) + codec + b"\x00"),
        full_box(b"infe", 2, struct.pack(">HH", 2, 0) + b"Exif" + b"\x00"),
        full_box(b"infe", 2, struct.pack(">HH", 3, 0) + b"mime\x00application/rdf+xml\x00"),
    ]
    iinf = full_box(b"iinf", 0, struct.pack(">H", len(infes)) + b"".join(infes))
    iprp = box(b"iprp", box(b"ipco", full_box(b"ispe", 0, struct.pack(">II", width, height))))
    payloads = [image, exif, xmp]

    def meta_with(offsets: list[int]) -> bytes:
        iloc = b"\x44\x00" + struct.pack(">H", len(payloads))  # offset/length size 4
        for item_id, (at, payload) in enumerate(zip(offsets, payloads, strict=True), 1):
            length = len(payload) + (exif_length_extra if item_id == 2 else 0)
            iloc += struct.pack(">HHHII", item_id, 0, 1, at, length)
        return full_box(b"meta", 0, hdlr + pitm + full_box(b"iloc", 0, iloc) + iinf + iprp)

    mdat_payload_at = len(ftyp) + len(meta_with([0, 0, 0])) + 8
    offsets, at = [], mdat_payload_at
    for payload in payloads:
        offsets.append(at)
        at += len(payload)
    return ftyp + meta_with(offsets) + box(b"mdat", b"".join(payloads)) + trailing


# --- helpers --------------------------------------------------------------------------


def _threats(data: bytes, name: str) -> list[Finding]:
    report = inspect(load_bytes(data, path=Path(name)))
    return [f for f in report.findings if f.detector == "image_threats"]


def _metadata(data: bytes, name: str) -> list[Finding]:
    artifact = load_bytes(data, path=Path(name))
    assert FileMetadataInspector().applies_to(artifact)
    return list(FileMetadataInspector().inspect(artifact).findings)


def _one(findings: list[Finding], category: str) -> Finding:
    hits = [f for f in findings if f.category == category]
    assert len(hits) == 1, [(f.category, f.summary) for f in findings]
    return hits[0]


def _regions(finding: Finding) -> set[str]:
    return {str(h["region"]) for h in finding.details["hits"]}  # type: ignore[attr-defined]


def _set_tiff_dims(width: int, height: int) -> bytes:
    return (
        build_tiff(width=1, height=1, extra_entries=[])
        .replace(struct.pack("<HHII", 256, 4, 1, 1), struct.pack("<HHII", 256, 4, 1, width))
        .replace(struct.pack("<HHII", 257, 4, 1, 1), struct.pack("<HHII", 257, 4, 1, height))
    )


CLEAN_SAMPLES = [
    (build_webp(), "a.webp", "webp"),
    (build_lossy_webp(), "a.webp", "webp"),
    (build_webp(icc=b"profile-bytes", extended=True), "a.webp", "webp"),
    (build_animated_webp(), "a.webp", "webp"),
    (build_gif(NETSCAPE_LOOP, frames=3), "a.gif", "gif"),
    (build_bmp(), "a.bmp", "bmp"),
    (build_bmp(height=-2), "a.dib", "bmp"),
    (build_v5_bmp_with_profile(), "a.bmp", "bmp"),
    (build_ico(), "a.ico", "ico"),
    (build_ico(kind=2), "a.cur", "cur"),
    (build_tiff(), "a.tif", "tiff"),
    (build_tiff(endian=">"), "a.tiff", "tiff"),
    (build_tiff(big=True), "a.tiff", "tiff"),
    (build_heif(), "a.heic", "heif"),
    (build_heif(brand=b"avif"), "a.avif", "avif"),
]


# --- identity, end offsets and clean fixtures ------------------------------------------


@pytest.mark.parametrize(("data", "name", "kind"), CLEAN_SAMPLES)
def test_clean_fixture_has_no_threat_findings(data: bytes, name: str, kind: str) -> None:
    assert container_of(data) == kind
    assert sniff_file_type(data) == kind
    assert image_end_offset(data) == len(data)
    assert _threats(data, name) == []


def test_text_starting_with_bm_or_ii_is_not_an_image() -> None:
    assert container_of(b"BMW owners manual\n" * 3) is None
    assert container_of(b"II is two in roman numerals") is None


# --- trailing data and embedded signatures, every format ---------------------------------

APPENDED = [
    (build_webp(), "x.webp", "WEBP", ["strip_image_metadata"]),
    (build_gif(), "x.gif", "GIF", ["strip_image_metadata"]),
    (build_bmp(), "x.bmp", "BMP", []),
    (build_ico(), "x.ico", "ICO", []),
    (build_tiff(), "x.tif", "TIFF", []),
    (build_heif(), "x.heic", "HEIF", []),
    (build_heif(brand=b"avif"), "x.avif", "AVIF", []),
]


@pytest.mark.parametrize(("data", "name", "label", "removable"), APPENDED)
def test_appended_zip_is_trailing_data_and_a_signature(
    data: bytes, name: str, label: str, removable: list[str]
) -> None:
    zipped = build_zip()
    findings = _threats(data + zipped, name)
    trailing = _one(findings, "trailing_data")
    assert trailing.severity is Severity.WARNING
    assert trailing.summary == (
        f"{len(zipped)} byte(s) follow the end of the {label} image (may hide a payload)"
    )
    assert trailing.details["offset"] == len(data)
    assert "zip" in trailing.details["signatures"]  # type: ignore[operator]
    assert trailing.removable_by == removable
    embedded = _one(findings, "embedded_file_signature")
    assert embedded.severity is Severity.WARNING
    assert _regions(embedded) == {"trailing_data", "zip_end_of_central_directory"}
    assert embedded.removable_by == removable


@pytest.mark.parametrize(("data", "name", "label", "removable"), APPENDED)
def test_appended_php_is_found(data: bytes, name: str, label: str, removable: list[str]) -> None:
    findings = _threats(data + PHP, name)
    assert _one(findings, "trailing_data").details["signatures"] == ["php"]
    hits = _one(findings, "embedded_file_signature").details["hits"]
    assert hits == [
        {
            "kind": "php",
            "region": "trailing_data",
            "offset": len(data),
            "excerpt": PHP.decode("ascii"),
        }
    ]


# --- truncation and malformed structure ----------------------------------------------------

MALFORMED = [
    (build_webp()[:-3], "x.webp", "WebP RIFF size runs past the end of the file"),
    (
        build_webp()[:12] + b"VP8L\xff\x00\x00\x00" + build_webp()[20:],
        "x.webp",
        "WebP chunk at offset 12 runs past the end of the RIFF container",
    ),
    (build_gif()[:-1], "x.gif", "GIF end marker not found"),
    (build_bmp()[:-4], "x.bmp", "BMP pixel data runs past the end of the file"),
    (
        build_bmp()[:10] + struct.pack("<I", 20) + build_bmp()[14:],
        "x.bmp",
        "BMP pixel data offset 20 lies inside its headers",
    ),
    (build_ico()[:-10], "x.ico", "ICO image 2 of 2 lies outside the file"),
    (build_ico()[:20], "x.ico", "ICO directory runs past the end of the file"),
    (build_tiff(strip_counts=[10_000]), "x.tif", "TIFF strip data at offset 8 runs past"),
    (build_tiff(strip_counts=[2, 2]), "x.tif", "TIFF strip offsets and byte counts disagree"),
    (build_tiff(next_ifd=-1), "x.tif", "an IFD loop"),
    (build_tiff(next_ifd=10**6), "x.tif", "TIFF IFD at offset 1000000 lies outside the file"),
    (build_heif()[:-5], "x.heic", "HEIF 'mdat' box at offset"),
    (build_heif(exif_length_extra=500), "x.heic", "HEIF item 2 data lies outside the file"),
]


@pytest.mark.parametrize(("data", "name", "expected"), MALFORMED)
def test_damaged_structure_is_malformed(data: bytes, name: str, expected: str) -> None:
    findings = _threats(data, name)
    malformed = _one(findings, "malformed_container")
    assert malformed.severity is Severity.INFO
    assert expected in malformed.summary


def test_truncated_files_report_no_trailing_data() -> None:
    for data, name in [
        (build_webp()[:-3], "x.webp"),
        (build_bmp()[:-4], "x.bmp"),
        (build_heif()[:-5], "x.heic"),
        (build_tiff(strip_counts=[10_000]), "x.tif"),
    ]:
        assert not any(f.category == "trailing_data" for f in _threats(data, name)), name


# --- decompression-bomb dimensions --------------------------------------------------------

BOMBS = [
    (build_webp(extended=True, width=16_384, height=16_384), "x.webp", 16_384),
    (build_webp(width=16_384, height=16_384), "x.webp", 16_384),
    (build_lossy_webp(16_383, 16_383), "x.webp", 16_383),
    (build_heif(width=20_000, height=20_000), "x.heic", 20_000),
    (build_heif(brand=b"avif", width=20_000, height=20_000), "x.avif", 20_000),
    (_set_tiff_dims(20_000, 20_000), "x.tif", 20_000),
    (
        build_ico([build_png()]).replace(
            b"IHDR\x00\x00\x00\x01\x00\x00\x00\x01", b"IHDR\x00\x00N \x00\x00N "
        ),
        "x.ico",
        20_000,
    ),
    (build_bmp()[:18] + struct.pack("<ii", 20_000, 20_000) + build_bmp()[26:], "x.bmp", 20_000),
]


@pytest.mark.parametrize(("data", "name", "side"), BOMBS)
def test_huge_dimensions_are_a_bomb_risk(data: bytes, name: str, side: int) -> None:
    bomb = _one(_threats(data, name), "decompression_bomb_risk")
    assert bomb.severity is Severity.WARNING
    assert bomb.details["width"] == side


# --- metadata payloads with script markers ---------------------------------------------------


def test_webp_xmp_with_php_is_a_removable_signature() -> None:
    data = build_webp(xmp=b"<x:xmpmeta>" + PHP + b"</x:xmpmeta>")
    embedded = _one(_threats(data, "x.webp"), "embedded_file_signature")
    assert _regions(embedded) == {"webp XMP chunk"}
    assert embedded.removable_by == ["strip_image_metadata"]


def test_webp_exif_with_script_is_found() -> None:
    data = build_webp(exif=b"MM\x00\x2a\x00\x00\x00\x08<script>x</script>")
    assert _regions(_one(_threats(data, "x.webp"), "embedded_file_signature")) == {
        "webp EXIF chunk"
    }


def test_gif_comment_with_php_is_a_removable_signature() -> None:
    data = build_gif(gif_comment(b"x " + PHP))
    embedded = _one(_threats(data, "x.gif"), "embedded_file_signature")
    assert _regions(embedded) == {"gif comment extension"}
    assert embedded.removable_by == ["strip_image_metadata"]


def test_gif_marker_split_by_a_sub_block_length_is_found() -> None:
    # "<?p" ends one sub-block and "hp" starts the next: only a reader that
    # joins sub-blocks sees "<?php".
    split = b"\x21\xfe\x03<?p\x02hp\x00"
    embedded = _one(_threats(build_gif(split), "x.gif"), "embedded_file_signature")
    hit = embedded.details["hits"][0]  # type: ignore[index]
    assert hit["kind"] == "php" and hit["region"] == "gif comment extension"


def test_gif_xmp_application_extension_is_scanned() -> None:
    data = build_gif(gif_application(b"XMP DataXMP", b"<x:xmpmeta><script>1</script>"))
    embedded = _one(_threats(data, "x.gif"), "embedded_file_signature")
    assert _regions(embedded) == {"gif application extension XMP DataXMP"}
    assert embedded.removable_by == ["strip_image_metadata"]


def test_gif_marker_in_loop_extension_is_not_removable() -> None:
    data = build_gif(gif_application(b"NETSCAPE2.0", b"\x01<html>"))
    embedded = _one(_threats(data, "x.gif"), "embedded_file_signature")
    assert embedded.removable_by == []


def test_tiff_description_and_xmp_are_scanned() -> None:
    data = build_tiff(description=b"note " + PHP, xmp=b"<x:xmpmeta><iframe src=x>")
    embedded = _one(_threats(data, "x.tif"), "embedded_file_signature")
    assert _regions(embedded) == {"tiff ImageDescription tag", "tiff XMP tag"}
    assert embedded.removable_by == []


def test_heif_exif_and_xmp_items_are_scanned() -> None:
    data = build_heif(exif=b"\x00\x00\x00\x06Exif\x00\x00" + PHP, xmp=b"<x:x><script>")
    embedded = _one(_threats(data, "x.heic"), "embedded_file_signature")
    assert _regions(embedded) == {"heif Exif item", "heif XMP item"}


def test_heif_image_data_is_not_scanned() -> None:
    # Compressed image data in mdat can hold any byte pattern by chance.
    assert _threats(build_heif(image=b"\x00\x00\x00\x10" + PHP + b"PK\x03\x04"), "x.heic") == []


def test_bmp_gap_before_pixels_is_scanned() -> None:
    data = build_bmp(gap=b"\x00" * 4 + PHP)
    embedded = _one(_threats(data, "x.bmp"), "embedded_file_signature")
    assert _regions(embedded) == {"bmp gap before pixel data"}
    assert _threats(build_bmp(gap=b"\x00" * 16), "x.bmp") == []


def test_ico_gap_between_images_is_scanned() -> None:
    data = build_ico(gap=b"PK\x03\x04" + b"\x00" * 30)
    embedded = _one(_threats(data, "x.ico"), "embedded_file_signature")
    assert _regions(embedded) == {"ico gap between images"}


# --- benign trailers: NOTICE, and WARNING again when a signature is present ---------------


def test_bmp_trailer_covered_by_bfsize_is_a_notice() -> None:
    plain = build_bmp()
    data = build_bmp(trailing=b"\x01\x02\x03\x04", bf_size=len(plain) + 4)
    trailing = _one(_threats(data, "x.bmp"), "trailing_data")
    assert trailing.severity is Severity.NOTICE
    assert trailing.details["reason"] == "BMP headers declare more bytes than the pixel data needs"
    signed = build_bmp(trailing=PHP, bf_size=len(plain) + len(PHP))
    assert _one(_threats(signed, "x.bmp"), "trailing_data").severity is Severity.WARNING


def test_tiff_slack_is_a_notice_unless_it_holds_a_signature() -> None:
    trailing = _one(_threats(build_tiff(trailing=b"\x01slack"), "x.tif"), "trailing_data")
    assert trailing.severity is Severity.NOTICE
    assert trailing.details["reason"] == (
        "TIFF writers can leave unreferenced bytes after the last structure"
    )
    assert _one(_threats(build_tiff(trailing=PHP), "x.tif"), "trailing_data").severity is (
        Severity.WARNING
    )


def test_bmp_trailer_not_covered_by_headers_is_a_warning() -> None:
    trailing = _one(_threats(build_bmp(trailing=b"\x01\x02\x03"), "x.bmp"), "trailing_data")
    assert trailing.severity is Severity.WARNING


def test_zero_padding_after_webp_tiff_heif_is_a_notice() -> None:
    for data, name in [(build_webp(), "x.webp"), (build_tiff(), "x.tif"), (build_heif(), "x.heic")]:
        trailing = _one(_threats(data + b"\x00\x00", name), "trailing_data")
        assert trailing.severity is Severity.NOTICE
        assert trailing.details["reason"] == "zero padding"


# --- type mismatch -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "name", "declared", "detected", "severity"),
    [
        (build_zip(), "x.webp", "webp", "zip", Severity.WARNING),
        (build_zip(), "x.tiff", "tiff", "zip", Severity.WARNING),
        (PHP, "x.bmp", "bmp", "php", Severity.WARNING),
        (build_zip(), "x.heic", "heif", "zip", Severity.WARNING),
        (build_webp(), "x.png", "png", "webp", Severity.NOTICE),
        (build_heif(brand=b"avif"), "x.heic", "heif", "avif", Severity.NOTICE),
        (build_png(), "x.ico", "ico", "png", Severity.NOTICE),
        (build_tiff(), "x.avif", "avif", "tiff", Severity.NOTICE),
    ],
)
def test_type_mismatch(
    data: bytes, name: str, declared: str, detected: str, severity: Severity
) -> None:
    mismatch = _one(_threats(data, name), "type_mismatch")
    assert mismatch.details == {"declared": declared, "detected": detected}
    assert mismatch.severity is severity


# --- file_metadata: webp / gif / tiff --------------------------------------------------------


def test_webp_metadata_and_gps_location() -> None:
    data = build_webp(exif=_exif_app1_with_gps()[6:], xmp=b"<x:xmpmeta/>", icc=b"icc")
    findings = _metadata(data, "a.webp")
    meta = _one(findings, "webp_metadata")
    assert meta.details["chunks"] == ["EXIF", "ICCP", "XMP"]
    assert meta.removable_by == ["strip_image_metadata"]
    location = _one(findings, "photo_location")
    assert location.severity is Severity.WARNING
    assert location.details["gps_latitude"] == 37.8


def test_webp_exif_with_exif_prefix_is_read() -> None:
    findings = _metadata(build_webp(exif=_exif_app1_with_gps()), "a.webp")
    assert _one(findings, "photo_location").removable_by == ["strip_image_metadata"]


def test_webp_with_only_icc_is_not_removable() -> None:
    meta = _one(_metadata(build_webp(icc=b"icc"), "a.webp"), "webp_metadata")
    assert meta.removable_by == []


def test_gif_metadata_lists_comments_and_application_extensions() -> None:
    data = build_gif(gif_comment(b"made by x"), gif_application(b"XMP DataXMP", b"<x/>"))
    meta = _one(_metadata(data, "a.gif"), "gif_metadata")
    assert meta.summary == "GIF carries 2 metadata extension(s)"
    assert meta.details["comments"] == 1
    assert meta.details["comment"] == "made by x"
    assert meta.details["application_extensions"] == {"XMP DataXMP": 1}
    assert meta.removable_by == ["strip_image_metadata"]
    assert _metadata(build_gif(NETSCAPE_LOOP), "a.gif") == []


def test_tiff_metadata_and_gps_location() -> None:
    data = _exif_app1_with_gps()[6:]  # a whole TIFF: IFD0 with Make and a GPS IFD
    findings = _metadata(data, "a.tif")
    meta = _one(findings, "tiff_metadata")
    assert meta.details["tags"] == ["Make", "GPS IFD"]
    assert meta.details["entries"] == {"Make": "Canon"}
    assert meta.removable_by == []
    location = _one(findings, "photo_location")
    assert location.details["gps_longitude"] == pytest.approx(-122.416667)
    assert location.removable_by == []


def test_tiff_without_exif_ifd_has_no_photo_finding() -> None:
    findings = _metadata(build_tiff(description=b"scan"), "a.tif")
    assert [f.category for f in findings] == ["tiff_metadata"]


# --- robustness: every prefix, random corruption, pathological inputs ----------------------

ROBUSTNESS_SAMPLES = [
    (build_webp(exif=b"MM\x00\x2a", xmp=b"<x/>", icc=b"icc"), "x.webp"),
    (build_animated_webp(), "x.webp"),
    (build_gif(gif_comment(b"hello"), NETSCAPE_LOOP, frames=2, trailing=b"xx"), "x.gif"),
    (build_v5_bmp_with_profile(), "x.bmp"),
    (build_ico(), "x.ico"),
    (build_tiff(description=b"d", xmp=b"<x/>"), "x.tif"),
    (build_tiff(big=True, endian=">"), "x.tif"),
    (_exif_app1_with_gps()[6:], "x.tif"),
    (build_heif(), "x.heic"),
]


def _run_all(data: bytes, name: str) -> None:
    artifact = load_bytes(data, path=Path(name))
    ImageThreatInspector().inspect(artifact)
    if FileMetadataInspector().applies_to(artifact):
        FileMetadataInspector().inspect(artifact)


@pytest.mark.parametrize(("sample", "name"), ROBUSTNESS_SAMPLES)
def test_every_prefix_never_raises(sample: bytes, name: str) -> None:
    for cut in range(len(sample) + 1):
        for data in (sample[:cut], sample[:cut] + b"\xff" * 7):
            _run_all(data, name)


@pytest.mark.parametrize(("sample", "name"), ROBUSTNESS_SAMPLES)
def test_random_corruption_never_raises(sample: bytes, name: str) -> None:
    rng = random.Random(0)
    for _ in range(300):
        data = bytearray(sample)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        _run_all(bytes(data), name)


def _timed(data: bytes, name: str) -> float:
    start = time.perf_counter()
    _run_all(data, name)
    return time.perf_counter() - start


def test_deep_box_nesting_is_bounded() -> None:
    nested = b""
    for _ in range(5_000):
        nested = box(b"iprp", nested)
    data = build_heif()
    meta_end = data.index(b"mdat") - 4
    data = data[:meta_end] + box(b"meta", b"\x00" * 4 + nested) + data[meta_end:]
    assert _timed(data, "x.heic") < 1.0
    limited = _one(_threats(data, "x.heic"), "scan_limited")
    assert limited.summary == "HEIF boxes nest deeper than 16; not all were read"


def test_many_boxes_are_bounded() -> None:
    meta = box(b"meta", b"\x00" * 4 + box(b"iprp", box(b"free", b"") * 70_000))
    data = build_heif() + meta
    assert _timed(data, "x.heic") < 1.0
    assert _one(_threats(data, "x.heic"), "scan_limited")


def test_tiff_ifd_cycles_and_huge_counts_are_bounded() -> None:
    # A ring of 600 IFDs; each also lists 1,000 SubIFD pointers back into the ring.
    ring = 600
    table_at = 8 + 18 * ring
    data = b"II*\x00" + struct.pack("<I", 8)
    for i in range(ring):
        nxt = 8 + 18 * ((i + 1) % ring)
        data += struct.pack("<HHHII", 1, 330, 4, 1000, table_at) + struct.pack("<I", nxt)
    data += struct.pack("<1000I", *[8 + 18 * (i % ring) for i in range(1000)])
    assert _timed(data, "x.tif") < 1.0
    findings = _threats(data, "x.tif")
    assert "an IFD loop" in _one(findings, "malformed_container").summary
    assert _one(findings, "scan_limited").summary.startswith("TIFF has more than 1024 IFDs")
    # One IFD claiming 65,535 entries.
    huge = b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", 0xFFFF) + b"\x00" * 786_430
    assert _timed(huge, "x.tif") < 1.0


def test_gif_with_many_tiny_blocks_is_linear() -> None:
    data = build_gif(b"\x21\xfe\x00" * 100_000)
    assert _timed(data, "x.gif") < 1.0
    scan = scan_container(data)
    assert scan is not None and scan.end == len(data)


# --- review fixes: each byte searched once; SVG found by content -------------------------


def _heif_with_extents(size: int, extents: int) -> bytes:
    """An Exif item whose iloc lists ``extents`` extents, each covering the whole file."""
    base = build_heif()
    mdat_at = base.index(b"mdat") - 4
    head = b"\x44\x00" + struct.pack(">H", 1) + struct.pack(">HHH", 2, 0, extents)
    meta_len = len(full_box(b"meta", 0, full_box(b"iloc", 0, head + b"\x00" * 8 * extents)))
    filler_len = size - len(base) - meta_len - 8
    filler = box(b"free", PHP + b"A" * (filler_len - len(PHP)))
    total = len(base) + meta_len + len(filler)
    iloc = head + struct.pack(">II", 0, total) * extents
    meta = full_box(b"meta", 0, full_box(b"iloc", 0, iloc))
    return base[:mdat_at] + meta + base[mdat_at:] + filler


def _tiff_with_text_tags(size: int, ifds: int) -> bytes:
    """A chain of IFDs whose 270/305/315/700 values all cover the whole file."""
    data = bytearray(b"II*\x00" + struct.pack("<I", 8))
    step = 2 + 4 * 12 + 4
    for i in range(ifds):
        nxt = 8 + (i + 1) * step if i + 1 < ifds else 0
        data += struct.pack("<H", 4)
        for tag, ftype in ((270, 2), (305, 2), (315, 2), (700, 1)):
            data += struct.pack("<HHII", tag, ftype, size, 0)
        data += struct.pack("<I", nxt)
    return bytes(data + PHP + b"A" * (size - len(data) - len(PHP)))


def _scaling(small: bytes, big: bytes, name: str) -> float:
    """Time for ``big`` (4x ``small``) after checking it grows at most about linearly."""
    _run_all(small, name)  # warm up
    t_small, t_big = _timed(small, name), _timed(big, name)
    assert t_big <= 5 * t_small + 0.05, (t_small, t_big)
    return t_big


def test_heif_repeated_extents_are_searched_once() -> None:
    mib = 1024 * 1024
    small = _heif_with_extents(mib, 250)
    big = _heif_with_extents(4 * mib, 1000)
    assert _scaling(small, big, "x.heic") < 1.0
    embedded = _one(_threats(big, "x.heic"), "embedded_file_signature")
    assert "heif Exif item" in _regions(embedded)


def test_tiff_text_tags_shared_by_many_ifds_are_searched_once() -> None:
    mib = 1024 * 1024
    small = _tiff_with_text_tags(mib, 50)
    big = _tiff_with_text_tags(4 * mib, 200)
    assert _scaling(small, big, "x.tif") < 1.0
    embedded = _one(_threats(big, "x.tif"), "embedded_file_signature")
    assert _regions(embedded) == {f"tiff {n} tag" for n in ("ImageDescription", "Software")} | {
        "tiff Artist tag",
        "tiff XMP tag",
    }


SVG_SCRIPT = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'


def _threats_named(data: bytes, name: str | None) -> list[Finding]:
    report = inspect(load_bytes(data, path=Path(name) if name else None))
    return [f for f in report.findings if f.detector == "image_threats"]


@pytest.mark.parametrize("name", [None, "a.png", "a.svgz", "a.txt", "a"])
def test_svg_checks_run_on_svg_content_whatever_the_name(name: str | None) -> None:
    active = _one(_threats_named(SVG_SCRIPT, name), "svg_active_content")
    assert active.severity is Severity.WARNING
    # The SVG clean is routed by the .svg media type only, so nothing is claimed removable.
    assert active.removable_by == []


@pytest.mark.parametrize("name", ["a.svg", "a.SVG", "a.svg.", "a.svg ", "a.svg. ."])
def test_svg_name_still_claims_the_clean(name: str) -> None:
    # Trailing dots and spaces are dropped (Windows drops them on save), so these
    # names get the SVG media type and the SVG clean runs on them.
    active = _one(_threats_named(SVG_SCRIPT, name), "svg_active_content")
    assert active.removable_by == ["strip_svg_active_content"]
    report, out = analyze(load_bytes(SVG_SCRIPT, path=Path(name)), options=TransformOptions())
    assert report.transformation.accepted is True
    assert b"<script" not in out


def test_svg_content_under_a_raster_suffix_is_a_warning() -> None:
    mismatch = _one(_threats_named(SVG_SCRIPT, "a.png"), "type_mismatch")
    assert mismatch.severity is Severity.WARNING
    assert mismatch.details["detected"] == "svg"
    assert mismatch.details["reason"] == "SVG content can carry script; a raster suffix hides that"


def test_trailing_dots_and_spaces_are_dropped_from_the_suffix() -> None:
    mismatch = _one(_threats_named(build_zip(), "x.PNG. "), "type_mismatch")
    assert mismatch.details == {"declared": "png", "detected": "zip"}


def test_sniff_recognises_svg_after_a_prolog() -> None:
    prolog = b'\xef\xbb\xbf<?xml version="1.0"?>\n<!-- c -->\n<!DOCTYPE svg>\n'
    assert sniff_file_type(prolog + SVG_SCRIPT) == "svg"
    assert sniff_file_type(b'<svg:svg xmlns:svg="http://www.w3.org/2000/svg"/>') == "svg"


@pytest.mark.parametrize(
    ("data", "name"),
    [
        (b"<html><body><svg></svg><script>go()</script></body></html>", "a.html"),
        (b"# Title\n\n<svg width='1'></svg>\n<script>x()</script>\n", "README.md"),
        (b"<svgfoo><script>x()</script></svgfoo>", None),
    ],
)
def test_documents_with_inline_svg_are_not_svg(data: bytes, name: str | None) -> None:
    assert sniff_file_type(data) != "svg"
    assert not any(f.category == "svg_active_content" for f in _threats_named(data, name))


def test_svg_metadata_is_found_by_content() -> None:
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><metadata>x</metadata></svg>'
    artifact = load_bytes(svg, path=None)
    assert FileMetadataInspector().applies_to(artifact)
    found = _one(list(FileMetadataInspector().inspect(artifact).findings), "svg_metadata")
    assert found.removable_by == []


# --- PNG walk budget: many tiny chunks ---------------------------------------------------


def _png_with_empty_chunks(count: int) -> bytes:
    """A valid PNG with ``count`` empty ancillary chunks after IHDR (12 bytes each)."""
    base = build_png()
    return base[:33] + png_chunk(b"zzZz", b"") * count + base[33:]


def _inspect_and_transform(
    data: bytes, repeat: int = 1
) -> tuple[list[str], TransformationReport, float, float]:
    """Image-threat categories, the transformation, and the best inspect/transform times.

    ``inspect`` runs every default inspector, as ``litmus.analyze`` does.
    """
    artifact = load_bytes(data, path=Path("x.png"))
    scans, cleans = [], []
    for _ in range(repeat):
        start = time.perf_counter()
        report = inspect(artifact)
        scans.append(time.perf_counter() - start)
        start = time.perf_counter()
        tr, _, _ = transform(artifact, TransformOptions())
        cleans.append(time.perf_counter() - start)
    found = [f.category for f in report.findings if f.detector == "image_threats"]
    return found, tr, min(scans), min(cleans)


def test_png_over_the_chunk_budget_is_limited_and_refused() -> None:
    found, tr, _, _ = _inspect_and_transform(_png_with_empty_chunks(MAX_PNG_CHUNKS))
    assert found == ["scan_limited"]
    assert tr.accepted is False
    assert tr.rejected_reason == PNG_LIMIT_REFUSAL
    # The 32 MiB worst case stops at the same budget.
    found, tr, scan, clean = _inspect_and_transform(_png_with_empty_chunks(2_796_000))
    assert found == ["scan_limited"]
    assert scan < 2.0 and clean < 4.0, (scan, clean)


def test_png_just_under_the_budget_scales_linearly() -> None:
    _, small_tr, small_scan, small_clean = _inspect_and_transform(
        _png_with_empty_chunks(25_000), repeat=3
    )
    _, tr, scan, clean = _inspect_and_transform(
        _png_with_empty_chunks(MAX_PNG_CHUNKS - 10), repeat=3
    )
    assert small_tr.accepted is True and tr.accepted is True
    assert scan <= 5 * small_scan + 0.05 and clean <= 5 * small_clean + 0.05
    assert scan < 2.0 and clean < 4.0, (scan, clean)


def test_each_png_pass_walks_the_file_once(monkeypatch: pytest.MonkeyPatch) -> None:
    import litmus.image_structure as structure
    from litmus import pipeline
    from litmus.inspectors import file_metadata, image_threats
    from litmus.transform import file_strip
    from litmus.validate import binary

    walks = [0]
    real = structure.png_layout

    def counting(data: bytes) -> structure.PngLayout:
        walks[0] += 1
        return real(data)

    for module in (structure, pipeline, file_metadata, image_threats, file_strip, binary):
        monkeypatch.setattr(module, "png_layout", counting)
    artifact = load_bytes(build_png(text={"a": "b"}) + b"tail", path=Path("x.png"))
    from litmus.inspectors import default_inspectors

    for inspector in default_inspectors():
        if inspector.applies_to(artifact):
            walks[0] = 0
            inspector.inspect(artifact)
            assert walks[0] <= 1, inspector.name
    walks[0] = 0
    assert transform(artifact, TransformOptions())[0].accepted is True
    assert walks[0] == 3  # input layout, proof of input, proof of output
