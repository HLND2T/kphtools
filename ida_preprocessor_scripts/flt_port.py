from __future__ import annotations

from pathlib import Path

import pefile

from ida_preprocessor_scripts.generic_func import preprocess_func_xrefs_symbol
from symbol_artifacts import artifact_path, write_func_yaml


OPEN_CLIENT_PORT = "FltpOpenClientPort"
PORT_IMPORTS = (b"ObReferenceObjectByName", b"ObCreateObject", b"ObInsertObject")


async def locate_open_client_port(session, binary_dir: Path, debug: bool) -> dict | None:
    try:
        with pefile.PE(str(binary_dir / "fltmgr.sys"), fast_load=True) as pe:
            if pe.FILE_HEADER.Machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
                return None
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            imports = {
                item.name: item.address
                for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
                for item in library.imports
                if item.name in PORT_IMPORTS
            }
            image_base = pe.OPTIONAL_HEADER.ImageBase
    except (OSError, pefile.PEFormatError):
        return None
    if len(imports) != len(PORT_IMPORTS):
        return None

    # Intersect the EA name reference with the three object-manager IAT references.
    payload = await preprocess_func_xrefs_symbol(
        session=session,
        symbol_name=OPEN_CLIENT_PORT,
        func_xref={
            "xref_strings": ["FULLMATCH:FLTPORT"],
            "xref_funcs": [hex(imports[name]) for name in PORT_IMPORTS],
        },
        binary_dir=binary_dir,
        image_base=image_base,
        debug=debug,
    )
    if payload is not None:
        write_func_yaml(artifact_path(binary_dir, OPEN_CLIENT_PORT), payload)
    return payload
