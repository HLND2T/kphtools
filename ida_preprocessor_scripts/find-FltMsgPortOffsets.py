from __future__ import annotations

import subprocess
from functools import lru_cache
from pathlib import Path
from uuid import UUID

import yaml

import download_symbols
import ida_mcp_resolver
import ida_preprocessor_common
import llvm_tools
from ida_preprocessor_scripts.flt_port import OPEN_CLIENT_PORT, locate_open_client_port
from ida_skill_preprocessor import PREPROCESS_STATUS_FAILED, PREPROCESS_STATUS_SUCCESS
from pdb_resolver import LLVM_PDBUTIL_TIMEOUT_SECONDS
from symbol_artifacts import artifact_path, load_artifact, write_struct_yaml


CLIENT = "FltMsgContextClientPort"
SERVER = "FltClientPortServerPort"
STRUCT_METADATA = {
    CLIENT: {"struct_name": "_FLT_CCB", "member_name": "Data.Port.Port"},
    SERVER: {"struct_name": "_FLT_PORT_OBJECT", "member_name": "ServerPort"},
}
FIRST_NON_SIMPLE_TYPE = 0x1000
UNSUPPORTED_OFFSET = 0xFFFF
POINTER_SIZE = 8
REGISTER = r"r(?:[abcd]x|[sd]i|[89]|1[0-5])"
STORE_POINTER = rf"(?i)mov\s+(?:qword ptr )?\[{REGISTER}(?:\s*\+\s*[0-9a-f]+h?)?\],\s*{REGISTER}"
STORE_RULES = {
    CLIENT: (
        "Store the ObCreateObject client pointer in the CCB later assigned to "
        "FileObject->FsContext2. Exclude the separate pool allocation holding the handle."
    ),
    SERVER: (
        "Store the ObReferenceObjectByName server pointer in the newly created "
        "client before ObInsertObject. Exclude callback loads."
    ),
}
LLM_DECOMPILE = [
    {
        "symbol_name": name,
        "prompt_path": "prompt/call_llm_decompile.md",
        "reference_yaml_paths": ["references/fltmgr/FltpOpenClientPort.{arch}.yaml"],
        "expected_result_sections": ["found_struct_offset"],
        "dependency_policy": {"FltpOpenClientPort.yaml": "required"},
        "expected_size": POINTER_SIZE,
        "instruction_rules": [{"regex": STORE_POINTER, "text": rule}],
    }
    for name, rule in STORE_RULES.items()
]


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


async def _decompile_offsets(session, binary_dir: Path, debug, llm_config):
    if ida_preprocessor_common.arch_from_binary_dir(binary_dir) != "amd64":
        return None
    if not llm_config or not llm_config.get("model") or not llm_config.get("api_key"):
        return None
    anchor_path = artifact_path(binary_dir, OPEN_CLIENT_PORT)
    anchor = load_artifact(anchor_path) if anchor_path.is_file() else {}
    if (
        anchor.get("func_name") != OPEN_CLIENT_PORT
        or not isinstance(anchor.get("func_va"), int)
        or not isinstance(anchor.get("func_rva"), int)
    ):
        # Running only -skill find-FltMsgPortOffsets skips the producer.
        anchor = await locate_open_client_port(session, binary_dir, debug)
    if not anchor:
        return None
    image_base = anchor["func_va"] - anchor["func_rva"]
    context = ida_preprocessor_common._prepare_llm_decompile_context(
        llm_decompile_specs=LLM_DECOMPILE,
        llm_config=llm_config,
        desired_fields_by_symbol={name: ["offset"] for name in STRUCT_METADATA},
        struct_metadata=STRUCT_METADATA,
        binary_dir=binary_dir,
        debug=debug,
    )
    if context is None:
        return None
    specs, config = context
    # Both queries share a validated batch. Publish neither on a partial match.
    offsets = {}
    for name, metadata in STRUCT_METADATA.items():
        payload = await ida_mcp_resolver.resolve_symbol_via_llm_decompile(
            session=session,
            symbol_name=name,
            category="struct_offset",
            binary_dir=binary_dir,
            image_base=image_base,
            llm_decompile_specs=specs,
            llm_config=config,
            struct_metadata=metadata,
            debug=debug,
        )
        if not payload or "bit_offset" in payload:
            return None
        offset = payload["offset"]
        if not 0 <= offset < UNSUPPORTED_OFFSET or offset % POINTER_SIZE:
            return None
        offsets[name] = offset
    return offsets


async def preprocess_skill(session, skill, symbol, binary_dir, pdb_path, debug, llm_config):
    name = symbol["name"] if isinstance(symbol, dict) else symbol.name
    if name not in STRUCT_METADATA:
        return PREPROCESS_STATUS_FAILED
    try:
        if pdb_path is None:
            offsets = await _decompile_offsets(session, Path(binary_dir), debug, llm_config)
            if offsets is None:
                raise ValueError("no verified x64 port offsets")
        else:
            info = download_symbols.parse_pdb_info(str(Path(binary_dir) / "fltmgr.sys"))
            if not info:
                raise ValueError("missing CodeView information")
            path = Path(pdb_path)
            offsets = _read_offsets(path, path.stat().st_mtime_ns, info["signature"])
    except (KeyError, ValueError, TypeError, subprocess.CalledProcessError, yaml.YAMLError) as exc:
        # Keep both fields unsupported together. Never guess via agent fallback.
        print(f"    Preprocess: unsupported fltmgr port layout for {binary_dir}: {exc}")
        offsets = {CLIENT: UNSUPPORTED_OFFSET, SERVER: UNSUPPORTED_OFFSET}
    payload = {**STRUCT_METADATA[name], "offset": offsets[name]}
    write_struct_yaml(artifact_path(binary_dir, name), payload)
    return PREPROCESS_STATUS_SUCCESS
