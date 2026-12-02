from .hardened import HardenedVerifier, ResourceLimitedVerifier
from .naive import NaiveVerifier
from .subprocess_v1 import SubprocessV1Verifier

TIERS: dict[str, type] = {
    "naive": NaiveVerifier,
    "subprocess_v1": SubprocessV1Verifier,
    "resource_limited": ResourceLimitedVerifier,
    "hardened": HardenedVerifier,
}


class Tier:
    """Marker base; tiers only need a `.verify(code, function_name, cases) -> VerifyResult` method."""


__all__ = ["TIERS", "Tier", "NaiveVerifier", "SubprocessV1Verifier", "ResourceLimitedVerifier", "HardenedVerifier"]
