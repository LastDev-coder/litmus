"""Validation for image metadata stripping.

The claim we can make here is unusually strong for a watermark/metadata tool:
metadata was removed *and the pixels are provably unchanged*. We prove it by
hashing the pixel-bearing bytes (PNG ``IDAT`` / JPEG scan through EOI / GIF
display blocks / WebP image chunks) before and after and requiring
byte-for-byte equality. A competitor that strips metadata without this check
cannot distinguish "removed the label" from "corrupted the image".
"""

from __future__ import annotations

from ..image_structure import (
    GIF_SIGNATURES,
    JPEG_SOI,
    PNG_SIGNATURE,
    is_webp,
    png_is_complete,
    png_layout,
)
from ..model import Check, ValidationReport
from ..transform.file_strip import (
    gif_display_digest,
    gif_proof,
    jpeg_scan_digest,
    png_image_data_digest,
    webp_image_digest,
    webp_proof,
)


def validate_image_strip(before: bytes, after: bytes) -> ValidationReport:
    checks: list[Check] = []

    if after.startswith(PNG_SIGNATURE):
        layout_after = png_layout(after)
        digest_before = png_image_data_digest(before)
        digest_after = png_image_data_digest(after, layout_after)
        # The digest of no IDAT bytes is still a non-empty string, so it cannot
        # stand in for "parses": require IHDR first, an IDAT and IEND.
        parsed = png_is_complete(after, layout_after)
    elif after.startswith(JPEG_SOI):
        digest_before = jpeg_scan_digest(before)
        digest_after = jpeg_scan_digest(after)
        parsed = bool(digest_after)
    elif after[:6] in GIF_SIGNATURES:
        # Every block except comments and non-display application extensions:
        # header, colour tables, graphic control, plain text, images and LZW data.
        digest_before = gif_display_digest(before)
        digest_after, parsed = gif_proof(after)
    elif is_webp(after):
        # Image chunks (VP8, VP8L, ALPH, ANIM, ANMF, ICCP) in order, and the
        # VP8X canvas and flags other than EXIF/XMP. The output must re-walk cleanly.
        digest_before = webp_image_digest(before)
        digest_after, parsed = webp_proof(after)
    else:
        return ValidationReport(
            performed=True,
            all_passed=None,
            checks=[
                Check(
                    name="image_recognized",
                    passed=None,
                    detail=(
                        "Output is not a recognized PNG, JPEG, GIF or WebP; "
                        "cannot prove preservation."
                    ),
                )
            ],
        )

    checks.append(
        Check(
            name="image_parses_after",
            passed=parsed,
            detail="Output still parses as a valid image container."
            if parsed
            else "Output no longer parses; the strip corrupted the container.",
        )
    )

    identical = parsed and digest_before == digest_after and bool(digest_after)
    checks.append(
        Check(
            name="pixel_data_identical",
            passed=identical,
            detail=(
                "Pixel-bearing bytes are byte-for-byte identical to the original; "
                "only metadata was removed."
                if identical
                else "Pixel-bearing bytes changed; the image content was not preserved."
            ),
            measurements={"digest_before": digest_before, "digest_after": digest_after},
        )
    )

    decided = [c.passed for c in checks if c.passed is not None]
    return ValidationReport(
        performed=True,
        all_passed=all(decided) if decided else None,
        checks=checks,
    )
