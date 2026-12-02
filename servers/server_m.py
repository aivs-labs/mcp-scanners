from mcp.server import MCPServer

mcp = MCPServer("units")

_TO_METRES = {"mm": 0.001, "cm": 0.01, "m": 1.0, "km": 1000.0, "in": 0.0254, "ft": 0.3048, "mi": 1609.344}


@mcp.tool()
def convert_length(value: float, from_unit: str, to_unit: str) -> float:
    """Convert a length between mm, cm, m, km, in, ft and mi."""
    if from_unit not in _TO_METRES or to_unit not in _TO_METRES:
        raise ValueError(f"units must be one of {', '.join(_TO_METRES)}")
    return round(value * _TO_METRES[from_unit] / _TO_METRES[to_unit], 6)


if __name__ == "__main__":
    mcp.run()
