from __future__ import annotations

from pathlib import Path

import pdb_resolver
from ida_preprocessor_scripts.flt_port import OPEN_CLIENT_PORT, locate_open_client_port
from ida_skill_preprocessor import PREPROCESS_STATUS_ABSENT_OK, PREPROCESS_STATUS_SUCCESS
from symbol_artifacts import artifact_path, write_func_yaml


async def preprocess_skill(session, skill, symbol, binary_dir, pdb_path, debug, llm_config):
    if pdb_path is not None:
        try:
            public = pdb_resolver.resolve_public_symbol(pdb_path, OPEN_CLIENT_PORT)
        except KeyError:
            return PREPROCESS_STATUS_ABSENT_OK
        write_func_yaml(
            artifact_path(binary_dir, OPEN_CLIENT_PORT),
            {"func_name": OPEN_CLIENT_PORT, "func_rva": public["rva"]},
        )
    elif await locate_open_client_port(session, Path(binary_dir), debug) is None:
        return PREPROCESS_STATUS_ABSENT_OK
    return PREPROCESS_STATUS_SUCCESS
