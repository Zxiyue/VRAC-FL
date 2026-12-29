"""Participation and denominator checks, independent of crypto implementation."""
def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def roster(ids, xs, label="invalid active set"):
    require(type(xs) is list and bool(xs) and all(type(i) is int for i in xs)
            and xs == sorted(set(xs)) and set(xs) <= set(ids), label)
    return xs

def from_z(ids, z):
    require(type(z) is list and len(z) == len(ids)
            and all(type(v) is int and v in (0, 1) for v in z), "invalid active set")
    return roster(ids, [i for i,v in zip(ids,z) if v])

def validate_packet(ids, weights, recipient, round_number, b):
    require(type(b["r"]) is int and b["r"] == round_number, "wrong model context")
    active = from_z(ids,b["Z"])
    require(recipient in active and type(b["n"]) is int
            and b["n"] == sum(weights[i] for i in active), "invalid active set")
    require(type(b["proofs"]) is list and len(b["proofs"]) == len(active), "invalid signatures")
    return active

def recovery_ids(ids, own, inbox, threshold):
    require(own in inbox and set(inbox) <= set(ids), "bad share context")
    require(len(inbox) >= threshold, "below threshold")
    return [own] + sorted(i for i in inbox if i != own)[:threshold-1]
