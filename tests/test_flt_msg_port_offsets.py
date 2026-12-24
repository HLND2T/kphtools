from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import yaml

import dump_symbols
from symbol_artifacts import load_artifact


def port_types():
    def member(name, type_id, offset):
        return {"Kind": "LF_MEMBER", "DataMember": {
            "Name": name, "Type": type_id, "FieldOffset": offset,
        }}

    def structure(name, fields):
        return {"Kind": "LF_STRUCTURE", "Class": {"Name": name, "FieldList": fields}}

    return {
        "PdbStream": {"Guid": "{00112233-4455-6677-8899-AABBCCDDEEFF}", "Age": 4},
        "DbiStream": {"Age": 1},
        "TpiStream": {"Records": [
            structure("_FLT_CCB", 0x1001),
            {"Kind": "LF_FIELDLIST", "FieldList": [member("Data", 0x1002, 24)]},
            {"Kind": "LF_UNION", "Union": {"FieldList": 0x1003}},
            {"Kind": "LF_FIELDLIST", "FieldList": [member("Port", 0x1004, 0)]},
            structure("_PORT_CCB", 0x1005),
            {"Kind": "LF_FIELDLIST", "FieldList": [member("Port", 0x1006, 8)]},
            {"Kind": "LF_POINTER", "Pointer": {"ReferentType": 0x1007}},
            structure("_FLT_PORT_OBJECT", 0x1008),
            {"Kind": "LF_FIELDLIST", "FieldList": [member("ServerPort", 0x1009, 40)]},
            {"Kind": "LF_POINTER", "Pointer": {"ReferentType": 0x100A}},
            structure("_FLT_SERVER_PORT_OBJECT", 0),
        ]},
    }


class TestFltMsgPortOffsets(TestCase):
    def run_finder(self, types):
        with TemporaryDirectory() as temp:
            arch = Path(temp) / "amd64"
            for image in ("ntoskrnl.exe", "fltmgr.sys"):
                directory = arch / f"{image}.10.0.1.2" / ("a" * 64)
                directory.mkdir(parents=True)
                (directory / image).touch()
            if types is not None:
                (directory / "fltMgr.pdb").touch()
            with (
                patch("download_symbols.parse_pdb_info", return_value={
                    "signature": "00112233445566778899AABBCCDDEEFF1",
                }),
                patch("subprocess.check_output", return_value=yaml.safe_dump(types).encode()),
                patch("llvm_tools.resolve_llvm_tool", return_value="llvm-pdbutil"),
                patch("dump_symbols.run_skill", side_effect=AssertionError("unexpected fallback")),
            ):
                self.assertEqual(0, dump_symbols.main([
                    "-symboldir", temp, "-skill", "find-FltMsgPortOffsets", "-arch", "amd64",
                ]))
            return [load_artifact(directory / f"{name}.yaml")["offset"] for name in (
                "FltMsgContextClientPort", "FltClientPortServerPort",
            )]

    def test_follows_nested_port_and_uses_client_as_second_base(self):
        self.assertEqual([32, 40], self.run_finder(port_types()))

    def test_rejects_both_when_server_pointer_targets_wrong_type(self):
        types = port_types()
        types["TpiStream"]["Records"][9]["Pointer"]["ReferentType"] = 0x1004
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(types))

    def test_rejects_wrong_dbi_age(self):
        types = port_types()
        types["DbiStream"]["Age"] = 2
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(types))

    def test_missing_pdb_is_unsupported(self):
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(None))

    def test_missing_context_member_invalidates_server_offset(self):
        types = port_types()
        types["TpiStream"]["Records"][5]["FieldList"].clear()
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(types))

    def test_rejects_overflow_in_nested_offset(self):
        types = port_types()
        types["TpiStream"]["Records"][1]["FieldList"][0]["DataMember"]["FieldOffset"] = 0xFFF8
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(types))
