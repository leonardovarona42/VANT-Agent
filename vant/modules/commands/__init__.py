"""Governed SOAR/EDR commands: poller, executor, state store, firewall,
Ed25519 signed-envelope verification.

See docs/COMMANDS.md for the server contract and status mapping.
"""
from vant.modules.commands.executor import (
    APPROVAL_REQUIRED_TYPES,
    FORBIDDEN_TYPES,
    KNOWN_TYPES,
    CommandExecutor,
    CommandOutcome,
    map_server_status,
    screen_consent_granted,
)
from vant.modules.commands.firewall import (
    FirewallExecutionError,
    FirewallValidationError,
    LinuxFirewallAdapter,
    WindowsFirewallAdapter,
    default_adapter,
    validate_block_request,
    validate_target,
)
from vant.modules.commands.poller import CommandPoller
from vant.modules.commands.signing import (
    CommandSignatureError,
    build_envelope,
    canonical_envelope_bytes,
    ed25519_sign,
    ed25519_verify,
    sign_command,
    verify_command_signature,
)
from vant.modules.commands.state import CommandStateError, CommandStateStore

__all__ = [
    "APPROVAL_REQUIRED_TYPES",
    "CommandSignatureError",
    "FORBIDDEN_TYPES",
    "KNOWN_TYPES",
    "CommandExecutor",
    "CommandOutcome",
    "CommandPoller",
    "CommandStateError",
    "CommandStateStore",
    "FirewallExecutionError",
    "FirewallValidationError",
    "LinuxFirewallAdapter",
    "WindowsFirewallAdapter",
    "default_adapter",
    "map_server_status",
    "screen_consent_granted",
    "validate_block_request",
    "build_envelope",
    "canonical_envelope_bytes",
    "ed25519_sign",
    "ed25519_verify",
    "sign_command",
    "validate_target",
    "verify_command_signature",
]
