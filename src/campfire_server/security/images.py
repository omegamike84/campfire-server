"""Pure-Python strict PNG/WebP structure, metadata, and dimension validator."""

from __future__ import annotations

import hashlib
import struct

from fastapi import HTTPException, status

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_FORBIDDEN_CHUNKS = frozenset({b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"acTL"})
_WEBP_FORBIDDEN_CHUNKS = frozenset({b"ANIM", b"ANMF", b"EXIF", b"XMP "})
# RFC 9649 §2.7 VP8X flags: bit 1 = Animation, bit 2 = XMP, bit 3 = EXIF.
_WEBP_VP8X_FORBIDDEN_FLAGS = 0x02 | 0x04 | 0x08


def _validate_png(data: bytes) -> tuple[int, int]:
    total = len(data)
    offset = 8
    saw_ihdr = False
    saw_idat = False
    saw_iend = False
    width = 0
    height = 0

    while offset < total:
        if offset + 8 > total:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Malformed or truncated PNG chunk header",
            )
        chunk_len = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        data_start = offset + 8
        data_end = data_start + chunk_len
        crc_end = data_end + 4
        if crc_end > total:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Malformed or truncated PNG chunk",
            )

        if not saw_ihdr:
            if chunk_type != b"IHDR" or chunk_len != 13:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Malformed PNG IHDR chunk",
                )
            width, height = struct.unpack(">II", data[data_start : data_start + 8])
            saw_ihdr = True
        elif chunk_type == b"IHDR":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Duplicate PNG IHDR chunk",
            )

        if chunk_type in _PNG_FORBIDDEN_CHUNKS:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Disallowed PNG chunk: {chunk_type.decode('ascii', errors='replace')}",
            )

        if chunk_type == b"IDAT":
            saw_idat = True
        elif chunk_type == b"IEND":
            if chunk_len != 0:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Malformed PNG IEND chunk",
                )
            if crc_end != total:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Trailing data after PNG IEND chunk is not allowed",
                )
            saw_iend = True
            break

        offset = crc_end

    if not (saw_ihdr and saw_idat and saw_iend):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Malformed PNG: missing required IHDR, IDAT, or IEND chunk",
        )
    return width, height


def _validate_webp(data: bytes) -> tuple[int, int]:
    total = len(data)
    if total < 20:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Malformed WebP header",
        )
    riff_size = int.from_bytes(data[4:8], "little")
    if riff_size + 8 != total:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Malformed WebP RIFF size",
        )

    offset = 12
    first_chunk = True
    width = 0
    height = 0

    while offset < total:
        if offset + 8 > total:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Malformed or truncated WebP chunk header",
            )
        chunk_type = data[offset : offset + 4]
        chunk_size = int.from_bytes(data[offset + 4 : offset + 8], "little")
        data_start = offset + 8
        data_end = data_start + chunk_size
        next_offset = data_end + (chunk_size & 1)
        if data_end > total or next_offset > total:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Malformed or truncated WebP chunk",
            )

        if chunk_type in _WEBP_FORBIDDEN_CHUNKS:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Disallowed WebP chunk: {chunk_type.decode('ascii', errors='replace')}",
            )

        if first_chunk:
            first_chunk = False
            if chunk_type == b"VP8X":
                if chunk_size != 10:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="Malformed WebP VP8X chunk length",
                    )
                if data[data_start] & _WEBP_VP8X_FORBIDDEN_FLAGS != 0:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="Animated or metadata-bearing WebP images are not allowed",
                    )
                width = int.from_bytes(data[data_start + 4 : data_start + 7], "little") + 1
                height = int.from_bytes(data[data_start + 7 : data_start + 10], "little") + 1
            elif chunk_type == b"VP8 ":
                if chunk_size < 10:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="Malformed WebP VP8 chunk",
                    )
                # RFC 9649 / RFC 6386: frame_type bit 0 == 0 means keyframe.
                if (data[data_start] & 0x01) != 0:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="WebP VP8 frame must be a keyframe",
                    )
                if data[data_start + 3 : data_start + 6] != b"\x9d\x01\x2a":
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="Malformed WebP VP8 header",
                    )
                width = struct.unpack("<H", data[data_start + 6 : data_start + 8])[0] & 0x3FFF
                height = struct.unpack("<H", data[data_start + 8 : data_start + 10])[0] & 0x3FFF
            elif chunk_type == b"VP8L":
                if chunk_size < 5 or data[data_start] != 0x2F:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="Malformed WebP VP8L header",
                    )
                bits = struct.unpack("<I", data[data_start + 1 : data_start + 5])[0]
                width = (bits & 0x3FFF) + 1
                height = ((bits >> 14) & 0x3FFF) + 1
            else:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Unsupported WebP chunk format",
                )

        offset = next_offset

    if first_chunk:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Malformed WebP: missing image chunk",
        )
    return width, height


def validate_image_bytes(
    data: bytes,
    *,
    min_dim: int = 16,
    max_dim: int = 512,
    max_bytes: int = 262_144,
    label: str = "Image",
) -> tuple[str, str]:
    """Validate PNG/WebP magic bytes, chunk structure, metadata rules, size, and dimensions.

    Returns ``(mime_type, sha256_hex)``. Raises HTTP 422 on invalid input.
    """
    if not data or len(data) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{label} must be between 1 and {max_bytes} bytes",
        )

    if data.startswith(_PNG_SIGNATURE):
        width, height = _validate_png(data)
        mime = "image/png"
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        width, height = _validate_webp(data)
        mime = "image/webp"
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{label} must be a valid PNG or WebP image",
        )

    if not (min_dim <= width <= max_dim and min_dim <= height <= max_dim):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"{label} dimensions must be between "
                f"{min_dim}x{min_dim} and {max_dim}x{max_dim} pixels"
            ),
        )

    return mime, hashlib.sha256(data).hexdigest()
