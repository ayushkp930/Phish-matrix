"""Inert file/attachment magic-byte verification and hash normalization (zero execution)."""

from __future__ import annotations

import hashlib
import re

HASH_PATTERN = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")

# (detected_type, expected_extensions, expected_mime_prefixes)
MAGIC_SIGNATURES: list[tuple[bytes, str, set[str], tuple[str, ...]]] = [
    (b"MZ", "pe_executable", {"exe", "dll", "scr", "sys", "cpl", "ocx", "msi"}, ("application/x-dosexec", "application/vnd.microsoft.portable-executable", "application/octet-stream")),
    (b"\x7fELF", "elf_binary", {"elf", "so", "bin", "out"}, ("application/x-elf", "application/octet-stream")),
    (b"\xfe\xed\xfa\xce", "macho_binary", {"dylib", "bin"}, ("application/octet-stream",)),
    (b"\xcf\xfa\xed\xfe", "macho_binary", {"dylib", "bin"}, ("application/octet-stream",)),
    (b"%PDF-", "pdf", {"pdf"}, ("application/pdf",)),
    (b"PK\x03\x04", "zip_or_office", {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odt"}, ("application/zip", "application/vnd.openxmlformats", "application/java-archive", "application/vnd.android")),
    (b"Rar!\x1a\x07", "rar", {"rar"}, ("application/x-rar", "application/vnd.rar")),
    (b"7z\xbc\xaf\x27\x1c", "7z", {"7z"}, ("application/x-7z-compressed",)),
    (b"\x89PNG\r\n\x1a\n", "png", {"png"}, ("image/png",)),
    (b"\xff\xd8\xff", "jpeg", {"jpg", "jpeg"}, ("image/jpeg",)),
    (b"GIF87a", "gif", {"gif"}, ("image/gif",)),
    (b"GIF89a", "gif", {"gif"}, ("image/gif",)),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2_doc", {"doc", "xls", "ppt", "msg", "msi"}, ("application/msword", "application/vnd.ms-", "application/octet-stream")),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk", {"lnk"}, ("application/x-ms-shortcut", "application/octet-stream")),
]

SAFE_DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "png", "jpg", "jpeg", "gif"}
DANGEROUS_TYPES = {"pe_executable", "elf_binary", "macho_binary", "lnk", "html_or_script"}


def normalize_hash(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    cleaned = re.sub(r"^(?:md5|sha1|sha-1|sha256|sha-256)\s*:\s*", "", cleaned)
    return cleaned if HASH_PATTERN.fullmatch(cleaned) else None


def detect_magic_type(data: bytes) -> str:
    if not data:
        return "empty"
    for sig, label, _, _ in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return label
    head = data[:256].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script", b"<svg", b"<?xml")):
        return "html_or_script"
    if head.startswith((b"#!/bin/", b"#!/usr/bin/")):
        return "shell_script"
    return "unknown"


def inspect_artifact_bytes(data: bytes, filename: str = "", declared_mime: str = "") -> dict:
    detected = detect_magic_type(data)
    ext = filename.lower().rsplit(".", 1)[-1].strip() if "." in filename else ""
    mime = declared_mime.strip().lower()

    mismatch = False
    reason = ""
    if detected in DANGEROUS_TYPES and ext in SAFE_DOC_EXTS:
        mismatch = True
        reason = f"File bytes indicate {detected} but extension claims .{ext}."
    elif detected == "pdf" and ext in {"exe", "scr", "js", "vbs", "bat", "ps1"}:
        mismatch = True
        reason = f"PDF magic bytes with executable extension .{ext}."
    elif detected != "unknown" and mime:
        for _, label, exts, mime_prefixes in MAGIC_SIGNATURES:
            if label == detected and not mime.startswith(mime_prefixes) and mime != "application/octet-stream":
                if ext in SAFE_DOC_EXTS or detected in DANGEROUS_TYPES:
                    mismatch = True
                    reason = f"Magic bytes ({detected}) contradict declared MIME ({mime})."
                break

    return {
        "filename": filename[:180],
        "size_bytes": len(data),
        "declared_mime": mime[:80],
        "extension": ext[:16],
        "detected_type": detected,
        "mismatch": mismatch,
        "mismatch_reason": reason,
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
