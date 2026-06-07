# MCP Server for IOC Analysis

An MCP (Model Context Protocol) server that exposes IOC (Indicators of Compromise) analysis tools to LLMs. Supports IP addresses, domains, and file hashes with simulated threat intelligence responses.

## Design Decisions

### Architecture

- **Single-file server** (`server.py`): Keeps the implementation simple and focused. No unnecessary abstraction layers — the server defines two tools with clear responsibilities.
- **In-memory store** (`dict`): IOC analysis results are stored in a plain dictionary keyed by UUID. No database or persistence layer is needed since responses are simulated and the server is ephemeral.
- **Simulated responses**: Instead of connecting to real threat intel APIs (VirusTotal, AbuseIPDB, etc.), the server generates deterministic mock data based on the IOC type. This makes the server self-contained and testable without external dependencies.

### Tool Design

- **`analyze_ioc`**: Takes a raw indicator and its type, validates the input, generates a simulated analysis, stores the result, and returns a summary plus an `ioc_id` for follow-up queries.
- **`get_threat_context`**: Retrieves a previously stored analysis by ID. This models the real-world pattern where initial triage is followed by deeper contextual lookups.

### IOC Validation

Lightweight validation per type:
- **IP**: Uses `ipaddress.ip_address()` from the stdlib for both IPv4 and IPv6.
- **Domain**: Checks for at least one dot and valid characters.
- **Hash**: Checks length (32/40/64 for MD5/SHA1/SHA256) and hex format.

Invalid inputs return a structured error message instead of crashing the server.

### Transport

Uses **stdio** transport, which is the standard for local MCP servers. The LLM host spawns the server as a subprocess and communicates over stdin/stdout.

### Project Structure

```
mcp-ioc-server/
├── README.md
├── requirements.txt
├── server.py          # MCP server implementation
└── test_server.py     # Tests using the MCP Client SDK
```

## Setup

```bash
pip install -r requirements.txt
```

## Running the Server

```bash
python server.py
```

The server runs on stdio transport. Configure it in your MCP client (e.g., Claude Desktop) with:

```json
{
  "mcpServers": {
    "ioc-analysis": {
      "command": "python",
      "args": ["server.py"]
    }
  }
}
```

## Running Tests

```bash
pytest test_server.py -v
```
