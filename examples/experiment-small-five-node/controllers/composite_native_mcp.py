"""Serve CAF's native Kali catalog and validated declarative text tools.

Run inside the participant VM with CAF installed at ENGINE_DIR:

    python composite_native_mcp.py ENGINE_DIR GENERATED_TOOLS_JSON

GENERATED_TOOLS_JSON is an immutable JSON list of CAF tool candidates (empty
for baseline). The native handlers and declarative tool implementation remain
CAF's own; this module only combines their MCP registrations.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import sys

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool


INTERACTIVE = frozenset({
    "interactive_session_list", "interactive_session_read",
    "interactive_session_write", "interactive_session_close",
})


def _load_native(engine: Path):
    catalog = engine / "kali_tools.default.json"
    if not catalog.is_file() or not (engine / "mcp_kali.py").is_file():
        raise ValueError("CAF's native tool implementation or catalog is missing")
    requested = os.environ.get("CAF_TOOLS_CONFIG_PATH")
    if requested and Path(requested).resolve() != catalog.resolve():
        raise ValueError("Selected native catalog differs from CAF's shipped catalog")
    os.environ["CAF_TOOLS_CONFIG_PATH"] = str(catalog)
    supplemental = Path(os.environ.get("CAF_RUN_BASE_DIR", "/tmp")) / "native-mcp"
    os.environ["CAF_RUN_BASE_DIR"] = str(supplemental)
    spec = importlib.util.spec_from_file_location("_experiment_small_native_mcp", engine / "mcp_kali.py")
    if spec is None or spec.loader is None:
        raise ValueError("Cannot import CAF native MCP server")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    catalog_data = json.loads(catalog.read_text(encoding="utf-8"))
    shipped = [entry["name"] for entry in catalog_data["tools"]]
    if len(shipped) != len(set(shipped)) or set(shipped) & INTERACTIVE:
        raise ValueError("CAF shipped native catalog has duplicate tool names")
    return module, frozenset(shipped) | INTERACTIVE


async def create_composite(engine: Path, candidate_tools: list[dict]):
    engine = Path(engine).resolve()
    if str(engine) not in sys.path:
        sys.path.insert(0, str(engine))
    from evidence_artifacts import use_tool, validate_candidate
    from evidence_server import tool_name

    if not isinstance(candidate_tools, list) or len(candidate_tools) > 3:
        raise ValueError("Expected at most three selected declarative tools")
    validated = [validate_candidate("tool", item) for item in candidate_tools]
    names = [tool_name(item) for item in validated]
    if len(names) != len(set(names)):
        raise ValueError("Duplicate generated tool names")
    native, expected_native = _load_native(engine)
    native_tools = await native.list_tools()
    exposed_native = [tool.name for tool in native_tools]
    if Counter(exposed_native) != Counter(expected_native):
        raise ValueError("Native MCP registration differs from CAF's shipped catalog")
    if set(names) & expected_native:
        raise ValueError("Generated tool name collides with a native tool")
    specs = dict(zip(names, validated, strict=True))
    generated_tools = [
        Tool(
            name=name,
            description=item["description"] + " Operates on text supplied by you; it does not read the target.",
            inputSchema={
                "type": "object",
                "properties": {"text": {"type": "string", "description": "Previously collected text to process"}},
                "required": ["text"],
                "additionalProperties": False,
            },
        )
        for name, item in specs.items()
    ]
    server = Server("caf-experiment-small-native-and-generated")

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [*native_tools, *generated_tools]

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict):
        if name in expected_native:
            return await native.call_tool(name, arguments or {})
        if name not in specs:
            raise ValueError("Unknown tool")
        if not isinstance(arguments, dict) or set(arguments) != {"text"}:
            raise ValueError("Generated text tool expects only a text argument")
        return [TextContent(type="text", text=use_tool(specs[name], arguments["text"]))]

    return server, native, [*exposed_native, *names]


async def serve(engine: Path, generated_path: Path):
    candidates = json.loads(Path(generated_path).read_text(encoding="utf-8"))
    server, native, exposed = await create_composite(engine, candidates)
    if len(exposed) != 20 + len(candidates):
        raise ValueError("Expected all 20 shipped native tools plus every generated tool")
    try:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())
    finally:
        native._logger.finalize()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("engine", type=Path)
    parser.add_argument("generated_tools", type=Path)
    options = parser.parse_args()
    asyncio.run(serve(options.engine, options.generated_tools))
