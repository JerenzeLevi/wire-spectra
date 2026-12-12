class WiremcpError(Exception):
    """An error whose message is safe and useful to show to the agent."""


class InvalidInput(WiremcpError):
    """The request was rejected before anything ran."""


class ToolFailure(WiremcpError):
    """An underlying Wireshark tool failed or timed out."""
