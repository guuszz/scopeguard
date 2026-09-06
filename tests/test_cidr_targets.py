import pytest

from scopeguard.core import Scope


@pytest.mark.parametrize(('allow', 'target', 'expected'), [
    ('10.0.0.0/24', '10.0.0.0/8', False),
    ('10.0.0.0/24', '10.0.0.0/24', True),
    ('10.0.0.0/24', '10.0.0.128/25', True),
    ('10.0.0.0/24', '10.0.1.0/24', False),
    ('10.0.0.0/24', '10.0.0.255/32', True),
    ('10.0.0.1', '10.0.0.1/32', True),
    ('10.0.0.0', '10.0.0.0/24', False),
    ('2001:db8::/64', '2001:db8::/32', False),
    ('2001:db8::/64', '2001:db8::/80', True),
    ('2001:db8::1', '2001:db8::1/128', True),
    ('2001:db8::/32', '10.0.0.0/24', False),
])
def test_entire_network_must_be_allowed(allow, target, expected):
    assert Scope([allow]).check(target).allowed is expected


@pytest.mark.parametrize('deny', ['10.0.0.99', '10.0.0.128/25', '10.0.0.255',
                                  '10.0.0.0/8', 'https://10.0.0.99/private'])
def test_any_denied_overlap_rejects_whole_network(deny):
    assert not Scope(['10.0.0.0/24'], [deny]).check('10.0.0.0/24').allowed


def test_disjoint_and_mixed_family_exclusions():
    assert Scope(['10.0.0.0/24'], ['10.0.1.0/24', '::1']).check('10.0.0.0/24').allowed
    assert not Scope(['2001:db8::/64'], ['2001:db8::ffff']).check('2001:db8::/64').allowed


def test_hostname_exclusion_is_unresolved_offline():
    assert not Scope(['10.0.0.0/24'], ['internal.example.test']).check('10.0.0.0/24').allowed


def test_allow_union_is_not_implicitly_compiled():
    assert not Scope(['10.0.0.0/25', '10.0.0.128/25']).check('10.0.0.0/24').allowed
