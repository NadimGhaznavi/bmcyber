"""Render only BMCyber's independent VRRP instance."""
from bmcyber.constants.DGateway import DGateway as G

BMFORGE_COMPONENT = {"id": "bmforge.keepalived", "spec_version": "0.1.0"}


def configuration(node, probe):
    interface, source, priority = G.NODES[node]
    peers = '\n'.join(f'        {ip}' for _, ip, _ in G.NODES.values() if ip != source)
    return f"""global_defs {{
    router_id BMCYBER_{node.upper()}
    enable_script_security
    script_user {G.PROBE_USER}
}}

vrrp_script bmcyber_ready {{
    script "{probe}"
    interval 3
    timeout 2
    fall 2
    rise 2
    weight 0
    init_fail
}}

vrrp_instance BMCYBER {{
    state BACKUP
    interface {interface}
    version 3
    virtual_router_id {G.VRID}
    priority {priority}
    advert_int 1
    nopreempt
    track_src_ip
    unicast_src_ip {source}
    check_unicast_src
    unicast_fault_no_peer
    unicast_peer {{
{peers}
    }}
    virtual_ipaddress {{
        {G.VIP}/32 dev {interface} preferred_lft 0
    }}
    track_script {{
        bmcyber_ready
    }}
}}
"""
