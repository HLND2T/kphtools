from __future__ import annotations

import subprocess
from functools import lru_cache
from pathlib import Path
from uuid import UUID

import yaml

import download_symbols
import llvm_tools
from ida_skill_preprocessor import PREPROCESS_STATUS_FAILED, PREPROCESS_STATUS_SUCCESS
from pdb_resolver import LLVM_PDBUTIL_TIMEOUT_SECONDS
from symbol_artifacts import artifact_path, write_struct_yaml


CLIENT = "FltMsgContextClientPort"
SERVER = "FltClientPortServerPort"
STRUCT_METADATA = {
    CLIENT: {"struct_name": "_FLT_CCB", "member_name": "Data.Port.Port"},
    SERVER: {"struct_name": "_FLT_PORT_OBJECT", "member_name": "ServerPort"},
}
FIRST_NON_SIMPLE_TYPE = 0x1000
UNSUPPORTED_OFFSET = 0xFFFF


def _resolve_offsets(records: list[dict]) -> dict[str, int]:
    # CodeView type indices include forward declarations. Resolve the containing
    # structures by name, but follow the anonymous Data union by its exact index.
    types = dict(enumerate(records, FIRST_NON_SIMPLE_TYPE))

    def structure(name):
        (definition,) = (
            record["Class"] for record in records
            if record["Kind"] == "LF_STRUCTURE"
            and record["Class"]["Name"] == name
            and record["Class"]["FieldList"]
        )
        return definition

    def member(owner, name):
        (field,) = (
            entry["DataMember"] for entry in types[owner["FieldList"]]["FieldList"]
            if entry["Kind"] == "LF_MEMBER" and entry["DataMember"]["Name"] == name
        )
        return field

    def require_pointer(field, target):
        pointer = types[field["Type"]]["Pointer"]
        if types[pointer["ReferentType"]]["Class"]["Name"] != target:
            raise ValueError(f"expected {field['Name']} to point to {target}")

    # FltpOpenClientPort stores the CCB in FileObject->FsContext2. Only
    # Data.Port.Port is relative to that CCB. ServerPort starts from its pointee.
    data = member(structure("_FLT_CCB"), "Data")
    port = member(types[data["Type"]]["Union"], "Port")
    if types[port["Type"]]["Class"]["Name"] != "_PORT_CCB":
        raise ValueError("unexpected _FLT_CCB.Data.Port type")
    client = member(structure("_PORT_CCB"), "Port")
    require_pointer(client, "_FLT_PORT_OBJECT")
    server = member(structure("_FLT_PORT_OBJECT"), "ServerPort")
    require_pointer(server, "_FLT_SERVER_PORT_OBJECT")

    offsets = {
        CLIENT: data["FieldOffset"] + port["FieldOffset"] + client["FieldOffset"],
        SERVER: server["FieldOffset"],
    }
    if not all(0 <= offset < UNSUPPORTED_OFFSET for offset in offsets.values()):
        raise ValueError("invalid uint16 offset")
    return offsets


# dump_symbols calls the finder once per output. Keep only the last pair.
@lru_cache(maxsize=1)
def _read_offsets(pdb_path: Path, mtime_ns: int, signature: str) -> dict[str, int]:
    output = subprocess.check_output(
        [
            llvm_tools.resolve_llvm_tool("llvm-pdbutil"), "pdb2yaml",
            "--no-file-headers", "--pdb-stream", "--dbi-stream", "--tpi-stream",
            str(pdb_path),
        ],
        timeout=LLVM_PDBUTIL_TIMEOUT_SECONDS,
    )
    pdb = yaml.load(output, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    # Public PDBs may have a higher PDB stream age after stripping. The DBI
    # stream retains the age recorded in the image's CodeView entry.
    guid = UUID(str(pdb["PdbStream"]["Guid"]))
    if f"{guid.hex}{pdb['DbiStream']['Age']:x}" != signature.lower():
        raise ValueError("PDB does not match fltmgr.sys")
    return _resolve_offsets(pdb["TpiStream"]["Records"])


async def preprocess_skill(session, skill, symbol, binary_dir, pdb_path, debug, llm_config):
    name = symbol["name"] if isinstance(symbol, dict) else symbol.name
    if name not in STRUCT_METADATA:
        return PREPROCESS_STATUS_FAILED
    try:
        info = download_symbols.parse_pdb_info(str(Path(binary_dir) / "fltmgr.sys"))
        if not info or not pdb_path:
            raise ValueError("missing CodeView information or PDB")
        path = Path(pdb_path)
        offsets = _read_offsets(path, path.stat().st_mtime_ns, info["signature"])
    except (KeyError, ValueError, TypeError, subprocess.CalledProcessError, yaml.YAMLError) as exc:
        # Keep both fields unsupported together. Never guess via agent fallback.
        print(f"    Preprocess: unsupported fltmgr port layout for {binary_dir}: {exc}")
        offsets = {CLIENT: UNSUPPORTED_OFFSET, SERVER: UNSUPPORTED_OFFSET}
    payload = {**STRUCT_METADATA[name], "offset": offsets[name]}
    write_struct_yaml(artifact_path(binary_dir, name), payload)
    return PREPROCESS_STATUS_SUCCESS
