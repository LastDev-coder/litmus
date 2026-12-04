from __future__ import annotations

import io
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from conftest import build_jpeg, build_png, png_chunk
from litmus.artifact import load_bytes
from litmus.image_structure import (
    MAX_INFLATE_BYTES,
    gif_end_offset,
    inflate_bounded,
    jpeg_end_offset,
    png_end_offset,
)
from litmus.inspectors import FileMetadataInspector, ImageThreatInspector
from litmus.model import Finding, Severity
from litmus.pipeline import TransformOptions, analyze, inspect
from litmus.transform.file_strip import jpeg_scan_digest, strip_jpeg_metadata, strip_png_metadata
from litmus.validate.binary import validate_image_strip

PHP = b"<?php system($_GET['c']); ?>"

# --- local fixture builders ---------------------------------------------------


def _seg(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def build_plain_jpeg(*, width: int = 1, height: int = 1, com: bytes | None = None) -> bytes:
    """A metadata-free baseline JPEG: DQT, SOF0, DHT, SOS, scan, EOI."""
    out = [b"\xff\xd8", _seg(0xDB, b"\x00" + bytes(range(64)))]
    out.append(_seg(0xC0, b"\x08" + struct.pack(">HH", height, width) + b"\x01\x01\x11\x00"))
    out.append(_seg(0xC4, b"\x00" + b"\x01" + b"\x00" * 15 + b"\x00"))
    if com is not None:
        out.append(_seg(0xFE, com))
    out.append(_seg(0xDA, b"\x01\x01\x00\x00\x3f\x00"))
    out.append(b"\x12\x34\xff\x00\x56")  # entropy-coded data with a stuffed 0xFF
    out.append(b"\xff\xd9")
    return b"".join(out)


def build_progressive_jpeg() -> bytes:
    """Two scans with a DHT between them, stuffed bytes, restart markers, and
    signature-like bytes inside the scan data that must not be flagged."""
    sos = _seg(0xDA, b"\x01\x01\x00\x00\x3f\x00")
    scan1 = b"\x12\xff\x00\x34\xff\xd0\x56PK\x03\x04\xff\x00<?php\xff\xd1\x01"
    scan2 = b"\xab\xcd\xff\x00\xef"
    return b"".join(
        [
            b"\xff\xd8",
            _seg(0xE0, b"JFIF\x00\x01\x02\x00\x00\x01\x00\x01\x00\x00"),
            _seg(0xDB, b"\x00" + bytes(range(64))),
            _seg(0xC2, b"\x08\x00\x01\x00\x01\x01\x01\x11\x00"),
            _seg(0xC4, b"\x00" + b"\x01" + b"\x00" * 15 + b"\x00"),
            sos,
            scan1,
            _seg(0xC4, b"\x10" + b"\x01" + b"\x00" * 15 + b"\x00"),
            sos,
            scan2,
            b"\xff\xd9",
        ]
    )


def build_gif(trailing: bytes = b"") -> bytes:
    header = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0)  # 2-colour global table
    gct = b"\x00\x00\x00\xff\xff\xff"
    gce = b"\x21\xf9\x04\x00\x00\x00\x00\x00"
    comment = b"\x21\xfe\x05hello\x00"
    descriptor = b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0)
    lzw = b"\x02\x02\x44\x01\x00"
    return header + gct + gce + comment + descriptor + lzw + b"\x3b" + trailing


def build_zip(member: bytes = PHP) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("shell.php", member)
    return buf.getvalue()


def _png_with_chunk_before_iend(chunk: bytes) -> bytes:
    png = build_png()
    iend = png.rindex(b"\x00\x00\x00\x00IEND")
    return png[:iend] + chunk + png[iend:]


def _threats(data: bytes, name: str) -> list[Finding]:
    report = inspect(load_bytes(data, path=Path(name)))
    return [f for f in report.findings if f.detector == "image_threats"]


def _one(findings: list[Finding], category: str) -> Finding:
    hits = [f for f in findings if f.category == category]
    assert len(hits) == 1, [f.category for f in findings]
    return hits[0]


# --- structure parsers --------------------------------------------------------


def test_end_offsets_on_clean_images() -> None:
    png, jpeg, gif = build_png(), build_plain_jpeg(), build_gif()
    assert png_end_offset(png) == len(png)
    assert jpeg_end_offset(jpeg) == len(jpeg)
    assert gif_end_offset(gif) == len(gif)


def test_progressive_jpeg_end_is_found_past_second_scan() -> None:
    jpeg = build_progressive_jpeg()
    assert jpeg_end_offset(jpeg) == len(jpeg)


def test_truncated_images_have_no_end() -> None:
    assert png_end_offset(build_png()[:-6]) is None
    assert jpeg_end_offset(build_plain_jpeg()[:-2]) is None
    assert gif_end_offset(build_gif()[:-1]) is None


def test_parsers_never_raise_on_any_prefix_or_corruption() -> None:
    samples = [build_png(text={"a": "b"}), build_progressive_jpeg(), build_gif(b"xx")]
    inspector = ImageThreatInspector()
    for sample in samples:
        for cut in range(len(sample) + 1):
            for data in (sample[:cut], sample[:cut] + b"\xff" * 7):
                artifact = load_bytes(data, path=Path("x.png"))
                inspector.inspect(artifact)  # must not raise
                FileMetadataInspector().inspect(artifact)


def test_inflate_is_bounded() -> None:
    bomb = zlib.compress(b"\x00" * (8 * MAX_INFLATE_BYTES))
    out = inflate_bounded(bomb)
    assert out is not None and len(out) == MAX_INFLATE_BYTES
    assert inflate_bounded(b"not zlib") is None


# --- trailing data --------------------------------------------------------------


def test_png_with_trailing_zip() -> None:
    zipped = build_zip()
    data = build_png() + zipped
    findings = _threats(data, "x.png")
    trailing = _one(findings, "trailing_data")
    assert trailing.severity is Severity.WARNING
    assert (
        trailing.summary
        == f"{len(zipped)} byte(s) follow the end of the PNG image (may hide a payload)"
    )
    assert trailing.details["size"] == len(zipped)
    assert trailing.details["offset"] == len(build_png())
    assert "zip" in trailing.details["signatures"]  # type: ignore[operator]
    assert trailing.removable_by == ["strip_image_metadata"]
    embedded = _one(findings, "embedded_file_signature")
    regions = {h["region"] for h in embedded.details["hits"]}  # type: ignore[attr-defined]
    assert regions == {"trailing_data", "zip_end_of_central_directory"}
    assert embedded.removable_by == ["strip_image_metadata"]


def test_jpeg_with_trailing_php_after_eoi() -> None:
    data = build_jpeg() + PHP
    findings = _threats(data, "x.jpg")
    trailing = _one(findings, "trailing_data")
    assert trailing.details["size"] == len(PHP)
    assert trailing.details["signatures"] == ["php"]
    embedded = _one(findings, "embedded_file_signature")
    assert embedded.details["hits"] == [
        {
            "kind": "php",
            "region": "trailing_data",
            "offset": len(build_jpeg()),
            "excerpt": PHP.decode(),
        }
    ]


def test_progressive_jpeg_scan_bytes_are_not_flagged() -> None:
    # The scan data holds "PK\x03\x04" and "<?php": compressed pixel data is
    # never scanned for short signatures.
    assert _threats(build_progressive_jpeg(), "x.jpg") == []
    findings = _threats(build_progressive_jpeg() + b"tail", "x.jpg")
    assert _one(findings, "trailing_data").details["size"] == 4


def test_gif_with_trailing_data_is_marked_removable() -> None:
    findings = _threats(build_gif(b"PK\x03\x04payload"), "x.gif")
    trailing = _one(findings, "trailing_data")
    assert trailing.summary.endswith("follow the end of the GIF image (may hide a payload)")
    assert trailing.removable_by == ["strip_image_metadata"]
    assert _one(findings, "embedded_file_signature").removable_by == ["strip_image_metadata"]


def test_pe_magic_only_counts_at_start_of_trailing_region() -> None:
    at_start = _one(_threats(build_png() + b"MZ\x90\x00", "x.png"), "trailing_data")
    assert at_start.details["signatures"] == ["pe"]
    inside = _one(_threats(build_png() + b"xxMZ", "x.png"), "trailing_data")
    assert inside.details["signatures"] == []


def test_truncated_jpeg_reports_malformed_not_trailing() -> None:
    findings = _threats(build_plain_jpeg()[:-2], "x.jpg")
    malformed = _one(findings, "malformed_container")
    assert malformed.severity is Severity.INFO
    assert not any(f.category == "trailing_data" for f in findings)


def test_clean_images_have_no_threat_findings() -> None:
    for data, name in [
        (build_png(), "a.png"),
        (build_jpeg(xmp=True), "a.jpg"),
        (build_plain_jpeg(), "a.jpg"),
        (build_gif(), "a.gif"),
    ]:
        assert _threats(data, name) == [], name


# --- embedded signatures in structure and metadata -------------------------------


def test_polyglot_zip_eocd_hidden_in_a_png_chunk() -> None:
    zipped = bytearray(build_zip())
    tail = 4 + 12  # this chunk's CRC + the IEND chunk follow the archive
    zipped[-2:] = struct.pack("<H", tail)  # comment length reaches EOF exactly
    data = _png_with_chunk_before_iend(png_chunk(b"ruSt", bytes(zipped)))
    findings = _threats(data, "x.png")
    assert not any(f.category == "trailing_data" for f in findings)
    embedded = _one(findings, "embedded_file_signature")
    assert [h["region"] for h in embedded.details["hits"]] == [  # type: ignore[attr-defined]
        "zip_end_of_central_directory"
    ]
    assert embedded.removable_by == []  # the strip keeps unknown chunks


def test_png_text_chunk_with_php() -> None:
    findings = _threats(build_png(text={"Comment": "<?PHP echo 1; ?>"}), "x.png")
    embedded = _one(findings, "embedded_file_signature")
    hit = embedded.details["hits"][0]  # type: ignore[index]
    assert hit["kind"] == "php" and hit["region"] == "png tEXt chunk"
    assert embedded.removable_by == ["strip_image_metadata"]


def test_png_compressed_text_chunk_is_inflated_and_scanned() -> None:
    ztxt = png_chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"x <script>alert(1)</script>"))
    findings = _threats(_png_with_chunk_before_iend(ztxt), "x.png")
    hit = _one(findings, "embedded_file_signature").details["hits"][0]  # type: ignore[index]
    assert hit["kind"] == "script" and hit["region"] == "png zTXt chunk"


def test_jpeg_comment_with_shebang() -> None:
    findings = _threats(build_plain_jpeg(com=b"#!/bin/sh\nrm -rf ~"), "x.jpg")
    hit = _one(findings, "embedded_file_signature").details["hits"][0]  # type: ignore[index]
    assert hit["kind"] == "shebang" and hit["region"] == "jpeg COM segment"


# --- corrupt chunks, dimensions, type mismatch ----------------------------------


def test_png_crc_mismatch_is_reported() -> None:
    png = bytearray(build_png(text={"a": "b"}))
    text_at = png.index(b"tEXt")
    crc_at = text_at + 4 + len(b"a\x00b")
    png[crc_at] ^= 0xFF
    corrupt = _one(_threats(bytes(png), "x.png"), "corrupt_chunk")
    assert corrupt.severity is Severity.NOTICE
    assert corrupt.details["chunks"] == ["tEXt"]
    assert corrupt.summary == "PNG has 1 chunk(s) whose CRC does not match: tEXt"


def test_huge_png_dimensions() -> None:
    png = bytearray(build_png())
    ihdr = struct.pack(">IIBBBBB", 20_000, 20_000, 8, 2, 0, 0, 0)
    png[16:29] = ihdr
    png[29:33] = struct.pack(">I", zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF)
    bomb = _one(_threats(bytes(png), "x.png"), "decompression_bomb_risk")
    assert bomb.severity is Severity.WARNING
    assert bomb.details["pixels"] == 400_000_000


def test_huge_jpeg_and_gif_dimensions() -> None:
    jpeg = build_plain_jpeg(width=65_535, height=65_535)
    assert _one(_threats(jpeg, "x.jpg"), "decompression_bomb_risk").details["width"] == 65_535
    gif = bytearray(build_gif())
    gif[6:10] = struct.pack("<HH", 50_000, 50_000)
    assert _one(_threats(bytes(gif), "x.gif"), "decompression_bomb_risk")


def test_png_extension_on_a_zip() -> None:
    mismatch = _one(_threats(build_zip(), "x.png"), "type_mismatch")
    assert mismatch.severity is Severity.WARNING
    assert mismatch.details == {"declared": "png", "detected": "zip"}
    assert mismatch.summary == "File extension says png but the content is zip"


def test_jpg_extension_on_a_png_is_a_notice() -> None:
    mismatch = _one(_threats(build_png(), "x.jpg"), "type_mismatch")
    assert mismatch.severity is Severity.NOTICE
    assert mismatch.details == {"declared": "jpeg", "detected": "png"}


# --- file_metadata fixes ---------------------------------------------------------


def _metadata(data: bytes, name: str) -> list[Finding]:
    return list(FileMetadataInspector().inspect(load_bytes(data, path=Path(name))).findings)


def test_metadata_free_jpeg_has_no_jpeg_metadata_finding() -> None:
    assert _metadata(build_plain_jpeg(), "a.jpg") == []


def test_jpeg_metadata_counts_only_app_and_com() -> None:
    finding = _one(_metadata(build_plain_jpeg(com=b"hello"), "a.jpg"), "jpeg_metadata")
    assert finding.details["segments"] == {"COM (comment)": 1}
    assert finding.summary == "JPEG carries 1 metadata segment(s)"
    assert finding.removable_by == ["strip_image_metadata"]


def test_unreadable_jpeg_segments_are_reported() -> None:
    finding = _one(_metadata(b"\xff\xd8\xff\xe0\x00", "a.jpg"), "malformed_container")
    assert finding.summary == "JPEG signature present but its segments could not be read"


def test_png_and_svg_metadata_name_their_strip_ops() -> None:
    png = _one(_metadata(build_png(text={"a": "b"}), "a.png"), "png_metadata")
    assert png.removable_by == ["strip_image_metadata"]
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><metadata>x</metadata></svg>'
    assert _one(_metadata(svg, "a.svg"), "svg_metadata").removable_by == ["strip_svg_metadata"]


# --- cleaning -----------------------------------------------------------------------


def _clean(data: bytes, name: str) -> tuple[object, bytes]:
    report, out = analyze(load_bytes(data, path=Path(name)), options=TransformOptions())
    return report, out


def test_png_trailing_payload_is_removed_with_pixel_proof() -> None:
    zipped = build_zip()
    report, out = _clean(build_png() + zipped, "x.png")
    assert report.transformation.accepted is True  # type: ignore[attr-defined]
    assert out == build_png()
    op = report.transformation.operations[0]  # type: ignore[attr-defined]
    assert f"trailing data ({len(zipped)} bytes)" in op.details["removed"]
    checks = {c.name: c.passed for c in report.validation.checks}  # type: ignore[attr-defined]
    assert checks == {"image_parses_after": True, "pixel_data_identical": True}


def test_jpeg_trailing_payload_is_removed_with_pixel_proof() -> None:
    original = build_jpeg(xmp=True) + PHP
    report, out = _clean(original, "x.jpg")
    assert report.transformation.accepted is True  # type: ignore[attr-defined]
    assert PHP not in out and out.endswith(b"\xff\xd9")
    removed = report.transformation.operations[0].details["removed"]  # type: ignore[attr-defined]
    assert f"trailing data ({len(PHP)} bytes)" in removed
    assert jpeg_scan_digest(out) == jpeg_scan_digest(original)


def test_progressive_jpeg_clean_keeps_every_scan() -> None:
    original = build_progressive_jpeg()
    out, removed, _ = strip_jpeg_metadata(original + b"junk")
    assert out == original
    assert removed == ["trailing data (4 bytes)"]


def test_jpeg_without_eoi_keeps_bytes_and_hashes_to_eof() -> None:
    truncated = build_plain_jpeg()[:-2] + b"\x01\x02"
    out, removed, digest = strip_jpeg_metadata(truncated)
    assert out == truncated and removed == []
    assert digest == jpeg_scan_digest(truncated)


def test_jpeg_comment_is_labelled_com() -> None:
    _, removed, _ = strip_jpeg_metadata(build_plain_jpeg(com=b"note"))
    assert removed == ["COM"]


def test_png_parse_check_requires_ihdr_idat_iend() -> None:
    png = build_png()
    stripped, _, _ = strip_png_metadata(png)
    idat = png.index(b"IDAT") - 4
    iend = png.index(b"\x00\x00\x00\x00IEND")
    broken = png[:idat] + png[iend:]
    report = validate_image_strip(png, broken)
    parses = next(c for c in report.checks if c.name == "image_parses_after")
    assert parses.passed is False and report.all_passed is False
    assert validate_image_strip(png, stripped).all_passed is True


def test_truncated_png_clean_is_rejected() -> None:
    report, out = _clean(build_png(text={"a": "b"})[:-12], "x.png")
    assert report.transformation.accepted is False  # type: ignore[attr-defined]
    assert "image_parses_after" in report.transformation.rejected_reason  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("data", "name"),
    [(build_png(text={"a": "b"}) + b"PK\x03\x04x", "x.png"), (build_jpeg(xmp=True) + PHP, "x.jpg")],
)
def test_image_clean_is_deterministic(data: bytes, name: str) -> None:
    assert _clean(data, name)[1] == _clean(data, name)[1]


# --- appended images: MPF / HDR gain map / motion photo (review 1b) ---------------

APPENDED_REFUSAL = (
    "JPEG stores additional images after its end marker (multi-picture / HDR gain map / "
    "motion photo); removing them would change what some displays show, so nothing was changed"
)


def _with_segment_after_soi(jpeg: bytes, segment: bytes) -> bytes:
    return jpeg[:2] + segment + jpeg[2:]


def _mpf_jpeg(appended: bytes) -> bytes:
    mpf = _seg(0xE2, b"MPF\x00MM\x00\x2a\x00\x00\x00\x08" + b"\x00" * 16)
    return _with_segment_after_soi(build_plain_jpeg(), mpf) + appended


def _xmp_jpeg(marker: bytes, appended: bytes) -> bytes:
    xmp = _seg(0xE1, b"http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta>" + marker + b"</x:xmpmeta>")
    return _with_segment_after_soi(build_plain_jpeg(), xmp) + appended


@pytest.mark.parametrize(
    "data",
    [
        _mpf_jpeg(build_plain_jpeg()),
        _xmp_jpeg(b'<Container:Directory><hdrgm:Version="1.0"/>', build_plain_jpeg()),
        _xmp_jpeg(b'GCamera:MotionPhoto="1"', b"\x00\x00\x00\x18ftypmp42"),
        _xmp_jpeg(b"<GContainer:Directory/>", build_plain_jpeg()),
    ],
)
def test_appended_images_are_a_notice_and_the_clean_refuses(data: bytes) -> None:
    findings = _threats(data, "x.jpg")
    trailing = _one(findings, "trailing_data")
    assert trailing.severity is Severity.NOTICE
    assert trailing.details["reason"] == "multi-picture/HDR/motion-photo container"
    assert trailing.removable_by == []
    report, out = _clean(data, "x.jpg")
    assert report.transformation.accepted is False  # type: ignore[attr-defined]
    assert report.transformation.rejected_reason == APPENDED_REFUSAL  # type: ignore[attr-defined]
    assert out == data


def test_signature_inside_appended_image_area_is_still_a_warning() -> None:
    data = _mpf_jpeg(build_plain_jpeg() + b"PK\x03\x04" + PHP)
    findings = _threats(data, "x.jpg")
    assert _one(findings, "trailing_data").severity is Severity.NOTICE
    embedded = _one(findings, "embedded_file_signature")
    assert embedded.severity is Severity.WARNING
    assert embedded.removable_by == []


# --- EXIF orientation (review 1c) --------------------------------------------------


def _tiff_with_orientation(value: int, endian: str = ">") -> bytes:
    order = b"MM" if endian == ">" else b"II"
    header = order + struct.pack(endian + "HI", 42, 8)
    ifd = struct.pack(endian + "H", 1)
    ifd += struct.pack(endian + "HHI", 0x0112, 3, 1) + struct.pack(endian + "HH", value, 0)
    return header + ifd + struct.pack(endian + "I", 0)


ORIENTATION_REFUSAL = (
    "the photo's EXIF orientation tag rotates or flips it on screen; removing the tag would "
    "change how it displays, so nothing was changed"
)


def test_exif_orientation_is_read() -> None:
    from litmus.exif import orientation_from_app1, orientation_from_tiff

    assert orientation_from_tiff(_tiff_with_orientation(6)) == 6
    assert orientation_from_tiff(_tiff_with_orientation(8, "<")) == 8
    assert orientation_from_app1(b"Exif\x00\x00" + _tiff_with_orientation(3)) == 3
    assert orientation_from_tiff(b"junk") is None
    assert orientation_from_app1(b"Exif\x00\x00" + _tiff_with_orientation(6)[:12]) is None


@pytest.mark.parametrize("container", ["jpeg", "png"])
def test_rotated_photo_clean_is_refused(container: str) -> None:
    tiff = _tiff_with_orientation(6)
    if container == "jpeg":
        data = _with_segment_after_soi(build_plain_jpeg(), _seg(0xE1, b"Exif\x00\x00" + tiff))
        name = "x.jpg"
    else:
        data = _png_with_chunk_before_iend(png_chunk(b"eXIf", tiff))
        name = "x.png"
    report, out = _clean(data, name)
    assert report.transformation.accepted is False  # type: ignore[attr-defined]
    assert report.transformation.rejected_reason == ORIENTATION_REFUSAL  # type: ignore[attr-defined]
    assert out == data


@pytest.mark.parametrize("container", ["jpeg", "png"])
def test_upright_photo_clean_still_works(container: str) -> None:
    tiff = _tiff_with_orientation(1)
    if container == "jpeg":
        data = _with_segment_after_soi(build_plain_jpeg(), _seg(0xE1, b"Exif\x00\x00" + tiff))
        name = "x.jpg"
    else:
        data = _png_with_chunk_before_iend(png_chunk(b"eXIf", tiff))
        name = "x.png"
    report, out = _clean(data, name)
    assert report.transformation.accepted is True  # type: ignore[attr-defined]
    assert b"Exif" not in out and b"eXIf" not in out


# --- shared inflate budget (review 2c) ------------------------------------------------


def test_png_text_inflate_budget_is_shared_across_chunks() -> None:
    from litmus.image_structure import (
        MAX_TOTAL_INFLATE_BYTES,
        InflateBudget,
        iter_png_text_values,
        png_layout,
    )

    one_mib = zlib.compress(b"A" * MAX_INFLATE_BYTES)
    chunks = b"".join(png_chunk(b"zTXt", b"k\x00\x00" + one_mib) for _ in range(20))
    data = _png_with_chunk_before_iend(chunks)
    budget = InflateBudget()
    inflated = sum(len(v) for _, _, v in iter_png_text_values(data, png_layout(data), budget))
    assert inflated == budget.used == MAX_TOTAL_INFLATE_BYTES == 8 * MAX_INFLATE_BYTES
    assert budget.exhausted is True
    limited = _one(_threats(data, "x.png"), "scan_limited")
    assert limited.severity is Severity.INFO
    assert limited.details["inflated_bytes"] == MAX_TOTAL_INFLATE_BYTES


# --- Benign trailers seen on real files are a NOTICE, not a WARNING ------------


def test_zero_padding_after_gif_is_a_notice() -> None:
    # Common GIF encoders pad the file with NUL bytes after the trailer.
    trailing = _one(_threats(build_gif(b"\x00" * 9), "x.gif"), "trailing_data")
    assert trailing.severity is Severity.NOTICE
    assert trailing.details["reason"] == "zero padding"


def test_samsung_seft_trailer_is_a_notice_and_still_removable() -> None:
    seft = b"\x00\x00\xa1\r\x11\x00\x00\x00Captured_App_Info" + b"x" * 20 + b"SEFH\x00SEFT"
    trailing = _one(_threats(build_jpeg() + seft, "x.jpg"), "trailing_data")
    assert trailing.severity is Severity.NOTICE
    assert trailing.details["reason"] == "Samsung metadata trailer (SEFT)"
    assert trailing.removable_by == ["strip_image_metadata"]


def test_signature_in_padding_or_seft_stays_a_warning() -> None:
    padded = _one(_threats(build_gif(b"\x00" * 4 + PHP), "x.gif"), "trailing_data")
    assert padded.severity is Severity.WARNING
    seft = _one(_threats(build_jpeg() + PHP + b"SEFT", "x.jpg"), "trailing_data")
    assert seft.severity is Severity.WARNING


def test_hidden_text_hits_carry_a_printable_excerpt() -> None:
    payload = b"<?php system($_GET['c']); \x00\x07 ?>\xe2\x80\x8b"
    hit = _one(_threats(build_jpeg() + payload, "x.jpg"), "embedded_file_signature")
    (h,) = hit.details["hits"]
    # Odd bytes inside the code show as visible dots; nothing invisible survives.
    assert h["excerpt"] == "<?php system($_GET['c']); \u00b7\u00b7 ?>"
    zip_hit = _one(_threats(build_png() + b"PK\x03\x04abc", "x.png"), "embedded_file_signature")
    assert "excerpt" not in zip_hit.details["hits"][0]
