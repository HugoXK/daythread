# Connectors and MCP

[Concepts index](README.md)

A **connector** is a versioned manifest plus an adapter (or a mock provider)
that maps an external source into Daythread entities; the SDK covers OAuth,
sync state, quotas and replay protection. Connector content is **untrusted**:
it taints the steps that read it, and outbound actions are classified by
`outbound.py` and dialled through `net.py`'s egress guard, which is
deny-by-default. **MCP** appears in two directions: Daythread can consume MCP
servers as connectors, and `dt mcp serve` exposes Daythread as a stdio MCP
server for other agents — read-only unless started with `--allow-write`, and
proposing a write still goes through policy and approval. Facts written
through the MCP server are stored untrusted, and proposed plans are always
untrusted regardless of any caller-supplied taint.

See [CONNECTOR-SDK](../CONNECTOR-SDK.md), [THREAT-MODEL](../THREAT-MODEL.md)
and [Architecture](../architecture.md) for where these boundaries sit in the
tree.
