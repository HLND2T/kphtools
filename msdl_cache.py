"""Read-through cache records for Microsoft's public PE symbol store."""

from collections import OrderedDict
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import tempfile
from threading import Lock
from time import monotonic

import requests

from download_symbols import DEFAULT_SYMBOL_SERVER_URL

PE_FILE_DESCRIPTIONS = {
    "ntoskrnl.exe": "NT Kernel & System",
    "ntkrnlmp.exe": "NT Kernel & System",
    "ntkrla57.exe": "NT Kernel & System",
    "win32k.sys": "Multi-User Win32 Driver",
    "win32kbase.sys": "Base Win32k Kernel Driver",
    "win32kfull.sys": "Full/Desktop Win32k Kernel Driver",
    "win32u.dll": "Win32u",
    "fltmgr.sys": "Microsoft Filesystem Filter Manager",
    "ci.dll": "Code Integrity Module",
    "ntdll.dll": "NT Layer DLL",
}
MAX_IMAGE_SIZE = 0x20000000
MAX_JSON_BYTES = 4096
CACHE_CAPACITY = 1024
NEGATIVE_TTL = 3600
MSDL_HEADERS = {"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"}


@dataclass(frozen=True)
class Image:
    filename: str
    timestamp: int
    size: int

    @classmethod
    def parse(cls, data):
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object")
        name = data.get("filename")
        if not isinstance(name, str) or name.lower() not in PE_FILE_DESCRIPTIONS:
            raise ValueError("Unsupported PE filename")
        numbers = []
        for field in ("timestamp", "size"):
            value = data.get(field)
            if not isinstance(value, str) or not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,8}", value):
                raise ValueError(f"{field} must be a hexadecimal string of 1 to 8 digits")
            numbers.append(int(value, 16))
        if not 0 < numbers[1] <= MAX_IMAGE_SIZE:
            raise ValueError("Invalid SizeOfImage")
        name = name.lower()
        return cls("ntoskrnl.exe" if name == "ntkrnlmp.exe" else name, *numbers)

    @property
    def key(self):
        return f"{self.timestamp:08X}{self.size:X}"

    @property
    def path(self):
        return f"msdl/{self.filename}/{self.key}.json"

    @property
    def url(self):
        return f"{DEFAULT_SYMBOL_SERVER_URL}/{self.filename}/{self.key}/{self.filename}"

    def fields(self):
        return dict(schema_version=1, filename=self.filename, timestamp=hex(self.timestamp),
                    size=hex(self.size), msdl_key=self.key, msdl_url=self.url)

    def validate(self, record):
        if not isinstance(record, dict) or any(record.get(k) != v for k, v in self.fields().items()):
            raise ValueError("MSDL cache identity mismatch")
        return record


def read_record(stream):
    data = stream.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise ValueError("Oversized MSDL record")
    return json.loads(data)


def atomic_write(path: Path, data: bytes, *, create=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    f = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".msdl-tmp-", delete=False)
    temp = Path(f.name)
    try:
        with f:
            f.write(data)
        if create:
            try:
                os.link(temp, path)
            except FileExistsError:
                pass
        else:
            os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


class LookupCache:
    def __init__(self):
        self.lock = Lock()
        self.inflight = {}
        self.positive = OrderedDict()
        self.negative = OrderedDict()

    def lookup(self, storage, image):
        with self.lock:
            if image in self.positive:
                self.positive.move_to_end(image)
                return self.positive[image]
            if self.negative.get(image, 0) > monotonic():
                return None
            future = self.inflight.get(image)
            owner = future is None
            if owner:
                self.inflight[image] = future = Future()
        if not owner:
            return future.result()
        try:
            record = self._load(storage, image)
            with self.lock:
                cache = self.negative if record is None else self.positive
                cache[image] = monotonic() + NEGATIVE_TTL if record is None else record
                cache.move_to_end(image)
                if len(cache) > CACHE_CAPACITY:
                    cache.popitem(last=False)
            future.set_result(record)
            return record
        except Exception as exc:
            future.set_exception(exc)
            raise
        finally:
            with self.lock:
                del self.inflight[image]

    @staticmethod
    def _load(storage, image):
        record = storage.read_record(image.path)
        if record is None:
            with requests.head(image.url, headers=MSDL_HEADERS, timeout=(3, 5), allow_redirects=True) as response:
                if response.status_code == 404:
                    return None
                if response.status_code != 200:
                    raise OSError(f"MSDL HEAD returned {response.status_code}")
                record = image.fields()
                record.update(checked_at=datetime.now(timezone.utc).isoformat(),
                              etag=response.headers.get("ETag"))
                length = response.headers.get("Content-Length")
                if length is not None:
                    record["content_length"] = int(length)
            record = storage.write_record(image.path, record, create=True)
        return image.validate(record)
