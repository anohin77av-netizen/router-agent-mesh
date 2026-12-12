"""Example: MCP Client configuration for Claude Desktop or Cursor."""

import json

# Example configuration snippet to place in claude_desktop_config.json
CLAUDE_CONFIG = {
    "mcpServers": {
        "agent-mesh": {
            "command": "agent-mesh-mcp",
            "args": [],
            "env": {
                "MESH_WORKSPACE": "C:\\Work\\Projects\\app",
                "MESH_STATE_DIR": "C:\\Users\\User\\AppData\\Local\\agent_mesh",
                "MESH_ROLE": "operator"
            }
        }
    }
}

if __name__ == "__main__":
    print("Configuration for claude_desktop_config.json:")
    print(json.dumps(CLAUDE_CONFIG, indent=2))
