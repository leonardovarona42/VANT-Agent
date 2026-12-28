"""Ed25519-signed command envelopes (agent #13; approval binding #16).

Authentication is not authorization: the bearer token on the pull channel
only proves the agent may *fetch* commands. A command is authorized only
when it carries a valid Ed25519 signature, from a locally pinned server
key, over a canonical envelope binding exactly::

    {v, key_id, command_id, device_id, tenant_id, action, params,
     issued_at, expires_at, nonce, approval_id, approver}

Rules enforced here (fail-closed, before any handler runs):

* No envelope / no signature / unknown ``key_id`` -> rejected. There is
  no unsigned fallback and no HMAC downgrade.
* ``device_id`` and ``tenant_id`` must equal this agent's local identity;
  a command signed for another device or tenant is rejected even though
  the signature itself is valid.
* ``action`` must equal ``command_type`` and ``params`` must equal the
  delivered ``payload`` byte-for-byte after canonicalization, so neither
  can be swapped after signing.
* ``expires_at`` is inside the signature: an expired envelope is
  rejected and its lifetime (``expires_at - issued_at``) is capped.
* ``nonce`` is single-use; the caller records it in the persistent state
  store (see ``CommandStateStore.claim_nonce``) so replay is rejected
  across restarts, not just within one process.
* Destructive actions require a non-empty ``approval_id`` *inside* the
  signed envelope, so the approval reference cannot be attached or
  altered after the fact. The agent can verify the approval was part of
  what the server signed; who approved remains a server-side record.

Ed25519 verification is implemented in pure Python (RFC 8032) because
the agent ships without ``cryptography`` (see requirements.txt) and a
security check must not silently disappear when an optional dependency
is missing. Only public keys are ever present on the agent; the signing
helper below exists for the server side and for tests, and must never
be given a production private key on an endpoint.
"""
import hashlib
import json
import re

ENVELOPE_VERSION = 1
_DOMAIN = b"vant-command-envelope-v1\n"
ENVELOPE_KEYS = {
    "v", "key_id", "command_id", "device_id", "tenant_id", "action",
    "params", "issued_at", "expires_at", "nonce", "approval_id", "approver",
}
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_MAX_PARAMS_BYTES = 64 * 1024
_CLOCK_SKEW_SECONDS = 60


class CommandSignatureError(ValueError):
    """Signature/envelope rejection with a stable machine-readable code."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032), pure Python, extended twisted-Edwards coordinates.
# ---------------------------------------------------------------------------
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_BY = (4 * pow(5, _Q - 2, _Q)) % _Q


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("point is not on the Ed25519 curve")
    return x


_BX = _xrecover(_BY)
if _BX & 1:
    _BX = _Q - _BX
_BASE = (_BX, _BY, 1, _BX * _BY % _Q)  # extended (X, Y, Z, T)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    d = 2 * z1 * z2 % _Q
    e, f, g, h = (b - a) % _Q, (d - c) % _Q, (d + c) % _Q, (b + a) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _point_double(p):
    x, y, z, _t = p
    a = x * x % _Q
    b = y * y % _Q
    c = 2 * z * z % _Q
    d = (-a) % _Q
    e = ((x + y) ** 2 - a - b) % _Q
    g, f, h = (d + b) % _Q, (d + b - c) % _Q, (d - b) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _scalarmult(point, scalar):
    result = _IDENTITY
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        scalar >>= 1
    return result


def _encode_point(point):
    x, y, z, _t = point
    zinv = pow(z, _Q - 2, _Q)
    ax, ay = x * zinv % _Q, y * zinv % _Q
    bits = [(ay >> i) & 1 for i in range(255)] + [ax & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(data):
    if len(data) != 32:
        raise ValueError("encoded point must be 32 bytes")
    value = int.from_bytes(data, "little")
    y = value & ((1 << 255) - 1)
    sign = value >> 255
    if y >= _Q:
        raise ValueError("non-canonical point encoding")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    if x == 0 and sign:
        raise ValueError("invalid point encoding (x=0 with sign bit)")
    return (x, y, 1, x * y % _Q)


def _points_equal(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % _Q == 0 and \
        (p[1] * q[2] - q[1] * p[2]) % _Q == 0


def _is_small_order(point):
    # Cofactor is 8: points whose order divides 8 (incl. identity) are
    # small-order and must never act as a public key or R value.
    return _points_equal(_scalarmult(point, 8), _IDENTITY)


def ed25519_verify(public_key, message, signature):
    """Return True iff ``signature`` is a valid Ed25519 signature.

    Rejects non-canonical encodings, ``S >= L`` and small-order public
    keys / R values, so a forged small-order key cannot validate.
    """
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        a_point = _decode_point(public_key)
        r_point = _decode_point(signature[:32])
        s_value = int.from_bytes(signature[32:], "little")
        if s_value >= _L:
            return False
        if _is_small_order(a_point) or _is_small_order(r_point):
            return False
        digest = hashlib.sha512(signature[:32] + public_key + message).digest()
        k_value = int.from_bytes(digest, "little") % _L
        left = _scalarmult(_BASE, s_value)
        right = _point_add(r_point, _scalarmult(a_point, k_value))
        return _points_equal(left, right)
    except (ValueError, TypeError):
        return False


def ed25519_sign(seed, message):
    """Sign with a 32-byte seed. Server-side / test helper only."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    public_key = _encode_point(_scalarmult(_BASE, scalar))
    r_value = int.from_bytes(
        hashlib.sha512(digest[32:] + message).digest(), "little") % _L
    r_encoded = _encode_point(_scalarmult(_BASE, r_value))
    k_value = int.from_bytes(
        hashlib.sha512(r_encoded + public_key + message).digest(),
        "little") % _L
    s_value = (r_value + k_value * scalar) % _L
    return public_key, r_encoded + s_value.to_bytes(32, "little")


def public_key_from_seed(seed):
    return ed25519_sign(seed, b"")[0]


# ---------------------------------------------------------------------------
# Canonical envelope
# ---------------------------------------------------------------------------
def canonical_envelope_bytes(envelope):
    """Deterministic bytes that are signed; domain-separated."""
    return _DOMAIN + json.dumps(
        envelope, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def build_envelope(*, key_id, command_id, device_id, tenant_id, action,
                   params, issued_at, expires_at, nonce,
                   approval_id=None, approver=None):
    """Assemble an envelope exactly as the server must sign it."""
    return {
        "v": ENVELOPE_VERSION,
        "key_id": str(key_id),
        "command_id": str(command_id),
        "device_id": str(device_id),
        "tenant_id": str(tenant_id),
        "action": str(action),
        "params": params or {},
        "issued_at": int(issued_at),
        "expires_at": int(expires_at),
        "nonce": str(nonce),
        "approval_id": approval_id,
        "approver": approver,
    }


def sign_command(command, seed, **envelope_kwargs):
    """Return a copy of ``command`` with envelope + signature attached.

    Server-side / test helper: the agent itself never holds ``seed``.
    """
    envelope = build_envelope(
        command_id=command["command_id"],
        action=command["command_type"],
        params=command.get("payload") or {},
        **envelope_kwargs,
    )
    _pub, signature = ed25519_sign(seed, canonical_envelope_bytes(envelope))
    signed = dict(command)
    signed["envelope"] = envelope
    signed["signature"] = signature.hex()
    return signed


def _fail(code, message):
    raise CommandSignatureError(code, message)


def verify_command_signature(command, *, public_keys, device_id, tenant_id,
                             now, max_lifetime_seconds=900,
                             approval_required_for=()):
    """Verify a command's signed envelope; return the envelope.

    ``public_keys`` maps ``key_id`` -> hex-encoded 32-byte public key
    (pinned locally; several entries allow key rotation). Raises
    :class:`CommandSignatureError` on any problem. Nonce single-use is
    *not* checked here: the caller must claim the returned nonce in the
    persistent store before executing, so a validly signed command that
    is rejected for another reason does not burn its nonce, and an
    invalid signature can never burn a legitimate one.
    """
    if not public_keys:
        _fail("signing_key_not_configured",
              "no pinned command-signing public key configured; "
              "refusing to execute (fail-closed)")
    if not device_id or not tenant_id:
        _fail("identity_not_configured",
              "local device_id/tenant_id not configured; cannot verify "
              "command binding (fail-closed)")
    envelope = command.get("envelope")
    signature_hex = command.get("signature")
    if not isinstance(envelope, dict) or not signature_hex:
        _fail("unsigned_command",
              "command has no signed envelope; authentication of the "
              "channel is not authorization to execute")
    if set(envelope) != ENVELOPE_KEYS:
        _fail("invalid_envelope",
              f"envelope keys must be exactly {sorted(ENVELOPE_KEYS)}")
    if envelope.get("v") != ENVELOPE_VERSION:
        _fail("invalid_envelope", "unsupported envelope version")

    key_id = envelope.get("key_id")
    key_hex = public_keys.get(key_id) if isinstance(key_id, str) else None
    if not key_hex:
        _fail("unknown_signing_key", f"signing key not pinned locally: {key_id!r}")
    try:
        public_key = bytes.fromhex(str(key_hex))
        signature = bytes.fromhex(str(signature_hex))
    except ValueError:
        _fail("invalid_signature", "signature/key is not valid hex")
    if len(public_key) != 32:
        _fail("signing_key_not_configured",
              f"pinned key {key_id!r} is not a 32-byte Ed25519 public key")

    for field in ("command_id", "device_id", "tenant_id", "action", "nonce"):
        if not isinstance(envelope.get(field), str) or not envelope[field]:
            _fail("invalid_envelope", f"envelope.{field} must be a non-empty string")
    if not _NONCE_RE.match(envelope["nonce"]):
        _fail("invalid_envelope", "envelope.nonce has an invalid format")
    for field in ("issued_at", "expires_at"):
        value = envelope.get(field)
        if isinstance(value, bool) or not isinstance(value, int):
            _fail("invalid_envelope", f"envelope.{field} must be an integer epoch")
    if not isinstance(envelope.get("params"), dict):
        _fail("invalid_envelope", "envelope.params must be an object")
    for field in ("approval_id", "approver"):
        value = envelope.get(field)
        if value is not None and (not isinstance(value, str) or not value):
            _fail("invalid_envelope", f"envelope.{field} must be a string or null")
    try:
        params_size = len(json.dumps(envelope["params"]).encode("utf-8"))
        canonical = canonical_envelope_bytes(envelope)
    except (TypeError, ValueError):
        _fail("invalid_envelope", "envelope is not canonically serializable")
    if params_size > _MAX_PARAMS_BYTES:
        _fail("invalid_envelope", "envelope.params exceeds size cap")

    if not ed25519_verify(public_key, canonical, signature):
        _fail("invalid_signature", "Ed25519 signature verification failed")

    # Binding: a valid signature for someone/something else authorizes
    # nothing here.
    if envelope["command_id"] != str(command.get("command_id") or ""):
        _fail("command_id_mismatch", "envelope command_id does not match command")
    if envelope["action"] != str(command.get("command_type") or ""):
        _fail("action_mismatch", "envelope action does not match command_type")
    if envelope["device_id"] != str(device_id):
        _fail("device_mismatch", "command was signed for a different device")
    if envelope["tenant_id"] != str(tenant_id):
        _fail("tenant_mismatch", "command was signed for a different tenant")
    payload = command.get("payload") or {}
    if json.dumps(payload, sort_keys=True) != json.dumps(
            envelope["params"], sort_keys=True):
        _fail("params_mismatch",
              "delivered payload differs from the signed params")
    payload_approval = payload.get("approval_id") if isinstance(payload, dict) else None
    if payload_approval is not None and payload_approval != envelope["approval_id"]:
        _fail("approval_mismatch",
              "payload approval_id differs from the signed approval_id")

    issued_at, expires_at = envelope["issued_at"], envelope["expires_at"]
    if expires_at <= issued_at:
        _fail("invalid_envelope", "expires_at must be after issued_at")
    if expires_at - issued_at > int(max_lifetime_seconds):
        _fail("envelope_lifetime_too_long",
              f"signed lifetime exceeds {int(max_lifetime_seconds)}s cap")
    if issued_at > now + _CLOCK_SKEW_SECONDS:
        _fail("envelope_not_yet_valid", "envelope issued_at is in the future")
    if now > expires_at:
        _fail("command_expired", "signed envelope has expired")

    if envelope["action"] in set(approval_required_for) \
            and not envelope["approval_id"]:
        _fail("approval_required",
              f"{envelope['action']} requires a signed approval_id")
    return envelope
