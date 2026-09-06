# CIDR decision boundary

The former matcher reduced a target network to its first address. A /24 allow
could approve a /8 and miss excluded addresses inside a target. Regression tests
reproduce both errors without network access.

Decision: approve a target CIDR only when a single IP/network allow rule contains
every address. An IP allow covers only /32 or /128. Any denied IP/network overlap
rejects the whole target. A URL exclusion with a literal IP conservatively denies
that address regardless of its path. Hostname exclusions make CIDR approval fail
closed: their address membership is unknown offline. Scalar matching is unchanged.

Alternatives: rejecting every CIDR is simpler but loses useful functionality;
compiling allow unions and subtracting exclusions requires an output-set contract,
not a boolean approval. Neither is silently substituted here. No DNS is performed.

Tests cover IPv4/IPv6, equal networks, subsets, supersets, disjoint networks,
single-address ranges, excluded boundaries, mixed families and unresolved names.
This is input validation, not a guarantee about redirects, DNS or downstream tools.

Implemented with Codex assistance; public history was not reconstructed.
