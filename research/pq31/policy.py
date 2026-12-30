"""Local policy over trusted observations, not an Ethereum light client."""
from dataclasses import dataclass, asdict
from hashlib import sha256
from guardian.policy import canonical


@dataclass(frozen=True)
class State:
    chain: int
    registry: str
    agent: str
    position: int
    at: int
    owner: str
    acquired: int
    bound_owner: str
    bound_at: int
    actor: str
    delegation_epoch: int
    account_key: str
    algorithm: str
    public: bytes
    since: int
    until: int
    enabled: bool = True
    revoked: bool = False
    terminal: bool = False
    complete: bool = True
    finalized: bool = True

    def identity(self):
        return self.chain, self.registry, self.agent

    def digest(self):
        fields = asdict(self)
        fields["public"] = sha256(self.public).hexdigest()
        return sha256(b"guardian.pq31.state.v1\0" + canonical(fields)).hexdigest()


def authority(s, actor):
    if s is None or s.complete is not True or s.finalized is not True:
        return "HOLD"
    if (any(type(x) is not int or x < 0 for x in
            (s.chain, s.position, s.at, s.acquired, s.bound_at, s.since, s.until, s.delegation_epoch))
            or any(type(x) is not str or not x for x in
                   (s.registry, s.agent, s.owner, s.bound_owner, s.actor, s.account_key, s.algorithm))
            or type(s.public) is not bytes or not s.public or s.acquired > s.position
            or s.bound_at > s.position or s.until <= s.since):
        return "HOLD"
    if s.revoked is not False or s.terminal is not False or s.enabled is not True:
        return "DENY"
    if s.owner != s.bound_owner or s.bound_at < s.acquired:
        return "DENY"
    if s.actor != actor or not s.since <= s.at < s.until:
        return "DENY"
    return "ALLOW"


def delegated_signature(profile, code_present, ecdsa_ok, erc1271_ok):
    """Semantic inputs at signature validation only. No EVM or signature parsing."""
    if any(type(v) is not bool for v in (code_present, ecdsa_ok, erc1271_ok)):
        raise ValueError("UNKNOWN_VERDICT")
    if profile == "ERC-8107":
        return ecdsa_ok or (code_present and erc1271_ok)
    if profile == "ERC-8448":
        return erc1271_ok if code_present else ecdsa_ok
    raise ValueError("PROFILE_REQUIRED")
