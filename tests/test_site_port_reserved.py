from test_ipv6_off_golden import load


def test_the_site_tunnel_port_is_never_granted():
    agent = load("node-agent.py")
    assert not agent.grantable(agent.SITE_PORT)
    assert agent.grantable(agent.SITE_PORT + 1) and agent.grantable(agent.SITE_PORT - 1)
