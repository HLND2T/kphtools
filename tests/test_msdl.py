import hashlib
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import alibabacloud_oss_v2 as oss
import requests

import ci_symbol_cache
import download_symbols
import msdl_cache
import msdl_sync
import oss_sync
from symbol_cache_metadata import ENTRY_NAME
from upload_server import DiskStorage, OssStorage, ThreadedHTTPServer, UploadHandler


class MsdlTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.storage = DiskStorage(self.root)
        self.params = dict(filename="NTKRNLMP.EXE", timestamp="000a", size="0x1000")
        self.image = msdl_cache.Image.parse(self.params)
        self.record = self.image.fields()

    def http_server(self):
        server = ThreadedHTTPServer(("127.0.0.1", 0), partial(UploadHandler, storage=self.storage))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/msdl"

    def head(self, status):
        response = MagicMock(status_code=status, headers={"Content-Length": "123"})
        response.__enter__.return_value = response
        return response

    def test_http_hit_is_durable_and_uses_canonical_identity(self):
        url = self.http_server()
        with patch("msdl_cache.requests.head", return_value=self.head(200)) as probe:
            response = requests.post(url, json=self.params, timeout=3)
            self.assertEqual(200, response.status_code)
            result = response.json()
            self.assertTrue(result["exists"])
            self.assertEqual(123, result["content_length"])
            self.assertEqual("msdl/ntoskrnl.exe/0000000A1000.json", self.image.path)
            self.assertEqual(self.image.url, result["msdl_url"])
            self.assertEqual(self.image.url, probe.call_args.args[0])
            # A restart loses the LRU, but the durable record still avoids a probe.
            self.storage.msdl_cache = msdl_cache.LookupCache()
            self.assertEqual(result, requests.post(url, json=self.params, timeout=3).json())
            probe.assert_called_once()

    def test_http_validation_and_retry_after_upstream_error(self):
        url = self.http_server()
        with patch("msdl_cache.requests.head", side_effect=[self.head(429), self.head(404)]) as probe:
            for update in (dict(size=1), dict(size="0"), dict(timestamp="100000000"),
                           dict(filename="../ntoskrnl.exe"), dict(size="20000001")):
                self.assertEqual(400, requests.post(url, json=self.params | update, timeout=3).status_code)
            self.assertEqual(415, requests.post(url, data=b"{}", timeout=3).status_code)
            self.assertEqual(413, requests.post(url, json="x" * 5000, timeout=3).status_code)
            for expected in (503, 200, 200):
                response = requests.post(url, json=self.params, timeout=3)
                self.assertEqual(expected, response.status_code)
                self.assertFalse(response.json()["exists"])
            self.assertEqual(2, probe.call_count)
            self.assertFalse((self.root / self.image.path).exists())

    def test_concurrent_lookups_share_probe_and_write(self):
        with (patch("msdl_cache.requests.head", return_value=self.head(200)) as probe,
              patch.object(self.storage, "write_record", wraps=self.storage.write_record) as write,
              ThreadPoolExecutor(max_workers=8) as pool):
            barrier = threading.Barrier(8)
            def lookup(_):
                barrier.wait(timeout=5)
                return self.storage.msdl_cache.lookup(self.storage, self.image)
            records = list(pool.map(lookup, range(8)))
            self.assertTrue(all(r == records[0] for r in records))
            probe.assert_called_once()
            write.assert_called_once()

    def test_oss_create_conflict_returns_winning_record(self):
        client = Mock()
        storage = OssStorage(client, oss, "symbols", "prefix")
        class Conflict(Exception):
            status_code = 409
        client.put_object.side_effect = Conflict()
        data = json.dumps(self.record | {"checked_at": "earlier"}).encode()
        client.get_object.return_value = SimpleNamespace(body=BytesIO(data), content_length=len(data))
        result = storage.write_record(self.image.path, self.record, create=True)
        request = client.put_object.call_args.args[0]
        self.assertEqual("prefix/" + self.image.path, request.key)
        self.assertTrue(request.forbid_overwrite)
        self.assertEqual("application/json", request.content_type)
        self.assertEqual("earlier", result["checked_at"])

    def test_negative_cache_expires_and_transient_failures_are_retried(self):
        lookup = self.storage.msdl_cache.lookup
        with (patch("msdl_cache.monotonic") as clock,
              patch("msdl_cache.requests.head", side_effect=[
                  self.head(404), requests.Timeout(), self.head(200)]) as head):
            clock.return_value = 1
            self.assertIsNone(lookup(self.storage, self.image))
            clock.return_value += msdl_cache.NEGATIVE_TTL - 1
            self.assertIsNone(lookup(self.storage, self.image))
            head.assert_called_once()
            clock.return_value += 1
            with self.assertRaises(requests.Timeout):
                lookup(self.storage, self.image)
            self.assertEqual(self.image.key, lookup(self.storage, self.image)["msdl_key"])

    def test_polling_retries_failed_records_and_publishes_allowed_outputs_once(self):
        sync = oss_sync.OSSSync.__new__(oss_sync.OSSSync)
        sync.config = dict(local_path=self.root, exclude=[], exclude_extension={".pdb"})
        sync.msdl_state = {False: {}}
        key = self.image.path
        versions = {key: "initial-etag"}
        paths = ("ntoskrnl.exe", "ntkrnlmp.pdb")
        for path in paths:
            (self.root / path).touch()
        sync.consume_msdl = Mock(side_effect=[{}, {key: paths}, {key: paths}])
        sync._upload_file_if_changed = Mock(return_value=True)
        for _ in range(3):
            sync._sync_msdl_records(versions, publish=True)
        self.assertEqual(2, sync.consume_msdl.call_count)
        sync._upload_file_if_changed.assert_called_once_with(paths[0])
        self.assertTrue(sync._should_ignore(key))
        (self.root / paths[1]).unlink()
        sync._sync_msdl_records(versions)
        self.assertEqual(3, sync.consume_msdl.call_count)

    def test_catalog_hit_skips_record_read_and_download(self):
        metadata = dict(file=self.image.filename, arch="amd64", version="1.2.3.4", sha256="a" * 64,
                        size="0x01000", timestamp="0x0000000a")
        shard = f"amd64/ntoskrnl.exe.1.2.3.4/{metadata['sha256']}"
        marker = self.root / shard / ENTRY_NAME
        marker.parent.mkdir(parents=True)
        marker.write_text(json.dumps(dict(schema=1, shard_id=shard, inputs_restored=False,
                                          shard={"metadata": metadata})))
        sync = Mock()
        sync._iter_oss_objects.return_value = [SimpleNamespace(key=self.image.path)]
        sync._relative_object_path.side_effect = lambda key: key
        sync.consume_msdl.side_effect = lambda keys: msdl_sync.consume_records(self.root, self.storage, keys)
        with (patch.object(oss_sync, "OSSSync", return_value=sync),
              patch.object(oss_sync, "load_config_from_environment", return_value={}),
              patch.object(self.storage, "read_record") as read):
            ci_symbol_cache.sync_oss(self.root, "oss2local")
            sync.consume_msdl.assert_called_once_with([self.image.path])
            read.assert_not_called()
            sync._download_file.assert_not_called()
            self.assertFalse((self.root / "msdl").exists())

    def test_materialization_retries_pdb_and_recovers_stale_hint(self):
        key = self.image.path
        self.storage.write_record(key, self.record, create=True)
        data = b"PE fixture"
        info = dict(file_name=self.image.filename, arch="x86", file_version="1.2.3.4")
        relative = f"x86/ntoskrnl.exe.1.2.3.4/{hashlib.sha256(data).hexdigest()}/ntoskrnl.exe"
        pe = MagicMock()
        pe.__enter__.return_value.FILE_HEADER.TimeDateStamp = self.image.timestamp
        pe.__enter__.return_value.OPTIONAL_HEADER.SizeOfImage = self.image.size
        def pdb_ok(pdb, target):
            (Path(target) / pdb["pdb_name"]).write_bytes(b"PDB")
            return download_symbols.DownloadStatus.SUCCESS
        def consume():
            return msdl_sync.consume_records(self.root, self.storage, [key])

        with (patch("msdl_sync._fetch_pe", return_value=data) as fetch,
              patch("msdl_sync.verify_pe_file", return_value=info),
              patch("msdl_sync.pefile.PE", return_value=pe),
              patch("download_symbols.parse_pdb_info", return_value={"pdb_name": "kernel.pdb"}),
              patch("download_symbols.download_pdb") as pdb):
            pdb.return_value = download_symbols.DownloadStatus.NOT_FOUND
            self.assertEqual({}, consume())
            self.assertFalse((self.root / relative).exists())
            self.assertNotIn("materialized", self.storage.read_record(key))
            pdb.side_effect = pdb_ok
            self.assertIn(key, consume())
            self.assertEqual(data, (self.root / relative).read_bytes())
            self.assertEqual(relative, self.storage.read_record(key)["materialized"]["relative_path"])
            fetch.reset_mock()
            pdb.reset_mock()
            self.assertIn(key, consume())
            fetch.assert_not_called()
            pdb.assert_not_called()
            (self.root / relative).with_name("kernel.pdb").unlink()
            self.assertIn(key, consume())
            fetch.assert_not_called()
            pdb.assert_called_once()
            (self.root / relative).unlink()
            pe.__enter__.return_value.FILE_HEADER.TimeDateStamp += 1
            self.assertEqual({}, consume())
            fetch.assert_called_once()
            self.assertFalse((self.root / relative).exists())

    def test_mismatched_record_is_never_fetched(self):
        self.storage.write_record(self.image.path, self.record | {"msdl_url": "https://example.invalid"}, create=True)
        with patch("msdl_sync.requests.get") as get:
            self.assertEqual({}, msdl_sync.consume_records(self.root, self.storage, [self.image.path]))
            get.assert_not_called()
