"""Narrow reader for the published, already-anchored ERC-8373 custody fixtures."""


def read_case(case, cutoff):
    art = case["artifact"]
    if art["anchored"] is not True:
        raise ValueError("OUTSIDE_FIXTURE_SCOPE")
    t = art["anchor_time"]
    binding = max((b for b in case["bindings"] if b["binding_anchor_time"] <= t),
                  key=lambda b: b["binding_anchor_time"])
    companion = art["pq_companion"] or {}
    if t < cutoff:
        rule = "anchored_before_cutoff"
    elif (companion.get("present") is True and companion.get("valid") is True
          and companion["pq_pubkey"] == binding["pq_pubkey"]):
        rule = "valid_pq_companion"
    else:
        rule = "post_cutoff_no_valid_companion"
    ok = rule != "post_cutoff_no_valid_companion"
    decision = dict(resolved=binding["name"], resolution_reason="resolved_at_anchor_time",
                    rule=rule, evidence="verified" if ok else "refuted",
                    decision="ADMIT" if ok else "REJECT")
    # Separate illustrative ownership view. It cannot alter the artifact decision.
    owner = case["identity"]["initial_owner"]
    inbound = 0
    for x in case["identity"]["transfers"]:
        if x["time"] > t:
            continue
        if x["from"] != owner or x["time"] < inbound:
            raise ValueError("INCONSISTENT_HISTORY")
        owner, inbound = x["to"], x["time"]
    eligible = owner == binding["secp256k1_pubkey"] and inbound <= binding["binding_anchor_time"]
    return decision, eligible
