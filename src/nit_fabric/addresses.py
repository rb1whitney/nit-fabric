"""Which address ranges count as "the whole internet"."""

import ipaddress


def covers_internet(cidr: str) -> bool:
    """True for 0.0.0.0/0 and ::/0, and for halves or quarters used to avoid writing them."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    # The largest private blocks are 10.0.0.0/8 and fc00::/7, so anything wider reaches the public internet
    return network.prefixlen < (8 if network.version == 4 else 7)
