"""Independent expectation tables for synthetic boundary enumeration. No SUT imports."""
from itertools import product


def cases():
    # Truth tables reflect positive obligations. Only ambiguity has HOLD precedence.
    for complete, final, enabled, revoked, terminal, owner, rebound, actor, time in product(
            *([(False, True)] * 8), (99, 100, 199, 200)):
        given = dict(complete=complete, finalized=final, enabled=enabled,
                     revoked=revoked, terminal=terminal, owner="a" if owner else "b",
                     bound_owner="a", acquired=4, bound_at=4 if rebound else 3,
                     actor="agent" if actor else "other", at=time, since=100, until=200)
        expected = "HOLD"
        if complete and final:
            obligations = [enabled, not revoked, not terminal, owner, rebound, actor,
                           time in {100, 199}]
            expected = "ALLOW" if all(obligations) else "DENY"
        yield given, expected
