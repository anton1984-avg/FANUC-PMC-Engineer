"""Tool catalog and handlers exposed to the DSH host plugin.

The catalog is the single source of truth: the DSH bridge reads the generated
``tools.json`` and registers exactly the tools whose ``status`` is ``ready``.
Schemas are plain JSON Schema so the same catalog can feed an MCP server.
"""
