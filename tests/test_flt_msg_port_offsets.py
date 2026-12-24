from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, patch

import yaml

import dump_symbols
from ida_preprocessor_scripts import flt_port
from ida_skill_preprocessor import _get_preprocess_entry
from symbol_artifacts import load_artifact, write_func_yaml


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


class TestFltOpenClientPort(IsolatedAsyncioTestCase):
    async def resolve_pair(self, *, server_store="mov [rax+20h], rcx", include_client=True):
        entry = _get_preprocess_entry("find-FltMsgPortOffsets")
        with TemporaryDirectory() as temp:
            directory = Path(temp) / "amd64" / "fltmgr.sys.10.0.1.2" / ("b" * 64)
            directory.mkdir(parents=True)
            write_func_yaml(directory / "FltpOpenClientPort.yaml", {
                "func_name": "FltpOpenClientPort", "func_va": 0x1C0001230, "func_rva": 0x1230,
            })
            config = {
                "api_key": "test", "model": "test", "max_retries": 1,
                "_expected_inputs": ["FltpOpenClientPort.yaml"], "_optional_inputs": [],
            }
            client_store = "mov [r14+18h], rax"
            targets = [{
                "func_name": "FltpOpenClientPort",
                "disasm_code": (
                    f"PAGE:00000001C0001230    {server_store}\n"
                    f"PAGE:00000001C0001240    {client_store}"
                ),
                "procedure": "void FltpOpenClientPort() {}",
            }]
            fields = [{
                "struct_name": "_FLT_PORT_OBJECT", "member_name": "ServerPort",
                "insn_va": "0x1c0001230", "insn_disasm": server_store, "size": "8", "offset": "0x20",
            }]
            if include_client:
                fields.append({
                    "struct_name": "_FLT_CCB", "member_name": "Data.Port.Port",
                    "insn_va": "0x1c0001240", "insn_disasm": client_store, "size": "8", "offset": "0x18",
                })
            result = yaml.safe_dump({
                "found_call": [], "found_funcptr": [], "found_gv": [], "found_struct_offset": fields,
            })
            offsets = []
            session = AsyncMock()
            with (
                patch("ida_mcp_resolver._load_llm_decompile_target_details_via_mcp", return_value=targets) as export,
                patch("ida_llm_decompile.call_llm_text", return_value=result) as llm,
            ):
                for name in ("FltMsgContextClientPort", "FltClientPortServerPort"):
                    await entry(session, None, SimpleNamespace(name=name), directory, None, False, config)
                    offsets.append(load_artifact(directory / f"{name}.yaml")["offset"])
                llm.assert_awaited_once()
                export.assert_awaited_once()
                self.assertEqual(0x1C0000000, export.await_args.kwargs["image_base"])
            return offsets

    async def test_no_pdb_resolves_the_pair_from_one_request(self):
        self.assertEqual([24, 32], await self.resolve_pair())

    async def test_rejects_partial_or_invalid_pointer_stores(self):
        for options in (
            {"include_client": False},
            {"server_store": "mov rcx, [rax+20h]"},
            {"server_store": "mov [rax+20h], ecx"},
            {"server_store": "mov [rax+30h], rcx"},
        ):
            with self.subTest(options=options):
                self.assertEqual([0xFFFF, 0xFFFF], await self.resolve_pair(**options))

    async def test_non_x64_does_not_use_ida_or_llm(self):
        entry = _get_preprocess_entry("find-FltMsgPortOffsets")
        with TemporaryDirectory() as temp:
            directory = Path(temp) / "arm64" / "fltmgr.sys.10.0.1.2" / ("a" * 64)
            directory.mkdir(parents=True)
            session = AsyncMock()
            name = "FltMsgContextClientPort"
            with patch("ida_mcp_resolver.resolve_symbol_via_llm_decompile") as llm:
                await entry(session, None, SimpleNamespace(name=name), directory, None, False,
                            {"api_key": "test", "model": "test"})
                llm.assert_not_awaited()
            session.call_tool.assert_not_called()
            self.assertEqual(0xFFFF, load_artifact(directory / f"{name}.yaml")["offset"])

    async def test_requires_unique_intersection_of_string_and_import_xrefs(self):
        base = 0x180000000
        imports = [
            SimpleNamespace(name=name, address=base + i * 8)
            for i, name in enumerate(flt_port.PORT_IMPORTS)
        ]
        candidates = {base + 0x1000, base + 0x2000}
        with (
            TemporaryDirectory() as temp,
            patch("pefile.PE") as pe,
            patch("ida_preprocessor_scripts.generic_func._collect_xref_func_starts_for_string",
                  return_value=candidates) as strings,
            patch("ida_preprocessor_scripts.generic_func._collect_xref_func_starts_for_ea",
                  return_value=candidates) as xrefs,
        ):
            image = pe.return_value.__enter__.return_value
            image.FILE_HEADER.Machine = 0x8664
            image.OPTIONAL_HEADER.ImageBase = base
            image.DIRECTORY_ENTRY_IMPORT = [SimpleNamespace(imports=imports)]
            directory = Path(temp)
            self.assertIsNone(await flt_port.locate_open_client_port(None, directory, False))
            self.assertFalse((directory / "FltpOpenClientPort.yaml").exists())
            self.assertEqual("FULLMATCH:FLTPORT", strings.await_args.kwargs["xref_string"])
            self.assertEqual([item.address for item in imports],
                             [call.kwargs["target_ea"] for call in xrefs.await_args_list])
            xrefs.side_effect = [candidates, candidates, {base + 0x2000}]
            anchor = await flt_port.locate_open_client_port(None, directory, False)
            self.assertEqual(0x2000, anchor["func_rva"])

    async def test_anchor_uses_pdb_without_ida(self):
        entry = _get_preprocess_entry("find-FltpOpenClientPort")
        self.assertIsNotNone(entry)
        with TemporaryDirectory() as temp, patch(
            "pdb_resolver.resolve_public_symbol", return_value={"rva": 0x1230}
        ):
            session = AsyncMock()
            status = await entry(session, None, None, Path(temp), "fltMgr.pdb", False, {})
            self.assertEqual("success", status)
            session.call_tool.assert_not_called()
            self.assertEqual(0x1230, load_artifact(Path(temp) / "FltpOpenClientPort.yaml")["func_rva"])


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

    def test_missing_pdb_without_a_valid_image_is_unsupported(self):
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(None))

    def test_missing_context_member_invalidates_server_offset(self):
        types = port_types()
        types["TpiStream"]["Records"][5]["FieldList"].clear()
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(types))

    def test_rejects_overflow_in_nested_offset(self):
        types = port_types()
        types["TpiStream"]["Records"][1]["FieldList"][0]["DataMember"]["FieldOffset"] = 0xFFF8
        self.assertEqual([0xFFFF, 0xFFFF], self.run_finder(types))
