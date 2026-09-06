# Changelog

## Unreleased
- Validate complete IPv4/IPv6 CIDR targets, not only their first address.
- Reject any deny IP/network overlap; conservatively reject unresolved hostname exclusions.
- Add containment, boundary, overlap and mixed-family regression tests.
