"""Materialize confirmed symbol-store images during OSS pulls."""

import hashlib
import logging
from pathlib import Path
import re
import tempfile

import pefile
import requests

import download_symbols
from msdl_cache import Image, MSDL_HEADERS
from symbol_cache_metadata import ENTRY_NAME, load_cached_entry
from upload_server import (
    ALLOW_ARCH, FILEVERSION_PATTERN, MAX_FILE_SIZE, StorageError, build_symbol_path,
    verify_pe_file,
)

logger = logging.getLogger(__name__)


def _hint_path(record, filename):
    hint = record.get("materialized")
    if not isinstance(hint, dict):
        return None
    arch, version, digest = (hint.get(k) for k in ("arch", "version", "sha256"))
    if (arch not in ALLOW_ARCH or not isinstance(version, str)
            or not FILEVERSION_PATTERN.fullmatch(version) or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        return None
    relative = build_symbol_path(arch, filename, version, digest)
    return relative if relative == hint.get("relative_path") else None


def _fetch_pe(image):
    with requests.get(image.url, headers=MSDL_HEADERS, timeout=(3, 60), stream=True) as response:
        if response.status_code != 200:
            raise OSError(f"MSDL GET returned {response.status_code}")
        data = bytearray()
        for chunk in response.iter_content(64 * 1024):
            if len(data) + len(chunk) > MAX_FILE_SIZE:
                raise ValueError("PE download exceeds file size limit")
            data.extend(chunk)
        return bytes(data)


def _ensure_pdb(path, directory):
    pdb = download_symbols.parse_pdb_info(str(path))
    if pdb is None:
        raise ValueError("PE has no readable CodeView record")
    name = pdb["pdb_name"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.pdb", name, re.I):
        raise ValueError("Invalid PDB filename")
    target = directory / name
    if target.is_file():
        return target
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".msdl-tmp-") as tmp:
        status = download_symbols.download_pdb(pdb, tmp)
        if status != download_symbols.DownloadStatus.SUCCESS:
            raise OSError(f"PDB download returned {status.name}")
        directory.mkdir(parents=True, exist_ok=True)
        (Path(tmp) / name).replace(target)
    return target


def _materialize(symbols, storage, key):
    record = storage.read_record(key)
    image = Image.parse(record)
    image.validate(record)
    if key != image.path:
        raise ValueError("MSDL object name does not match its record")
    hint = _hint_path(record, image.filename)
    if hint:
        path = symbols / hint
        if (path.is_file() and path.stat().st_size <= MAX_FILE_SIZE
                and hashlib.sha256(path.read_bytes()).hexdigest() == record["materialized"]["sha256"]):
            pdb = _ensure_pdb(path, path.parent)
            return hint, pdb.relative_to(symbols).as_posix()

    data = _fetch_pe(image)
    info = verify_pe_file(data)
    if info is None or info["file_name"] != image.filename:
        raise ValueError("Downloaded PE has unexpected identity")
    with pefile.PE(data=data, fast_load=True) as pe:
        if (pe.FILE_HEADER.TimeDateStamp, pe.OPTIONAL_HEADER.SizeOfImage) != (image.timestamp, image.size):
            raise ValueError("Downloaded PE headers disagree with MSDL record")
    digest = hashlib.sha256(data).hexdigest()
    relative = build_symbol_path(info["arch"], image.filename, info["file_version"], digest)
    target = symbols / relative
    with tempfile.TemporaryDirectory(dir=symbols, prefix=".msdl-tmp-") as tmp:
        staged = Path(tmp) / image.filename
        staged.write_bytes(data)
        pdb = _ensure_pdb(staged, target.parent)
        staged.replace(target)
    record["materialized"] = dict(arch=info["arch"], version=info["file_version"],
                                  sha256=digest, relative_path=relative)
    if relative != hint:
        try:
            storage.write_record(key, record, create=False)
        except (OSError, StorageError) as error:
            logger.warning("Could not save materialized path for %s: %s", key, error)
    return relative, pdb.relative_to(symbols).as_posix()


def consume_records(symbols, storage, keys):
    known = set()
    for marker in symbols.glob(f"*/*/*/{ENTRY_NAME}"):
        metadata = load_cached_entry(marker.parent)["shard"]["metadata"]
        try:
            image = Image.parse(dict(filename=metadata["file"], timestamp=metadata["timestamp"],
                                     size=metadata["size"]))
        except ValueError:
            continue
        known.add(image.path)
    files = {}
    for key in keys:
        if key in known:
            files[key] = ()
            continue
        try:
            files[key] = _materialize(symbols, storage, key)
        except (OSError, ValueError, StorageError, pefile.PEFormatError, RecursionError) as error:
            logger.warning("Deferring MSDL record %s: %s", key, error)
    return files
