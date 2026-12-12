"""Validate an APK and inventory its DEX archive members."""

import hashlib
import re
import struct
import zipfile
import zlib

from . import progress
from .manifest import split_reason


MANIFEST = "AndroidManifest.xml"
DEX_HEADER_SIZE = 112
BUFFER_SIZE = 1024 * 1024
SECONDARY_DEX = re.compile(r"classes([2-9]|[1-9][0-9]+)\.dex")


class IntakeError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def sha256(stream, first=b"", size=None):
    digest = hashlib.sha256(first)
    processed = len(first)
    if size is not None:
        progress.update("Hashing APK (bytes)", processed, size, force=True)
    for block in iter(lambda: stream.read(BUFFER_SIZE), b""):
        digest.update(block)
        if size is not None:
            processed += len(block)
            progress.update("Hashing APK (bytes)", processed, size)
    if size is not None:
        progress.update("Hashing APK (bytes)", processed, size, final=True)
    return digest.hexdigest()


def classpath_index(name):
    if name == "classes.dex":
        return 1
    match = SECONDARY_DEX.fullmatch(name)
    return int(match[1]) if match else None


def dex_record(archive, entry):
    with archive.open(entry) as stream:
        header = stream.read(120)
        magic = re.fullmatch(rb"dex\n([0-9]{3})\x00", header[:8])
        if not magic or len(header) < DEX_HEADER_SIZE:
            raise IntakeError("invalid_dex", f"Invalid DEX header in {entry.filename}")
        version = magic[1].decode("ascii")
        file_size, header_size, endian_tag = struct.unpack_from("<III", header, 32)
        if endian_tag == 0x78563412:
            file_size, header_size, endian_tag = struct.unpack_from(">III", header, 32)
        expected_size = 120 if int(version) >= 41 else DEX_HEADER_SIZE
        if (endian_tag != 0x12345678 or header_size != expected_size
                or not header_size <= file_size <= entry.file_size
                or (expected_size == DEX_HEADER_SIZE and file_size != entry.file_size)):
            raise IntakeError("invalid_dex", f"Invalid DEX header in {entry.filename}")
        if expected_size == 120:
            byte_order = "little" if header[40:44] == b"\x78\x56\x34\x12" else "big"
            container_size = int.from_bytes(header[112:116], byte_order)
            header_offset = int.from_bytes(header[116:120], byte_order)
            if container_size != entry.file_size or header_offset != 0:
                raise IntakeError("invalid_dex", f"Invalid DEX container in {entry.filename}")
        digest = sha256(stream, first=header)
    return {
        "name": entry.filename,
        "size": entry.file_size,
        "sha256": digest,
        "version": version,
        "classpath_index": classpath_index(entry.filename),
    }


def inventory(stream):
    try:
        with zipfile.ZipFile(stream) as archive:
            entries = archive.infolist()
            by_name = {entry.filename: entry for entry in entries}
            if len(by_name) != len(entries):
                raise IntakeError("duplicate_member", "APK contains duplicate ZIP names")
            if MANIFEST not in by_name:
                if any(entry.filename.lower().endswith(".apk") for entry in entries):
                    raise IntakeError(
                        "unsupported_split", "APK sets are unsupported. Supply one standalone APK."
                    )
                raise IntakeError("missing_manifest", f"APK has no {MANIFEST}")
            try:
                reason = split_reason(archive.read(MANIFEST))
            except (ValueError, struct.error) as error:
                raise IntakeError("invalid_manifest", str(error)) from error
            if reason:
                raise IntakeError("unsupported_split", reason)

            dex_files = []
            for entry in progress.track(entries, "Checking ZIP members"):
                if entry.filename == MANIFEST:
                    continue
                if entry.filename.endswith(".dex"):
                    dex_files.append(dex_record(archive, entry))
                else:
                    # Reading the complete member verifies its ZIP CRC.
                    with archive.open(entry) as member:
                        while member.read(BUFFER_SIZE):
                            pass
    except (zipfile.BadZipFile, EOFError, RuntimeError, NotImplementedError,
            zlib.error, UnicodeDecodeError) as error:
        raise IntakeError("invalid_archive", f"Cannot read APK ZIP: {error}") from error
    return sorted(dex_files, key=lambda dex: (
        dex["classpath_index"] is None, dex["classpath_index"] or 0, dex["name"]
    ))
