# Operator smoke policy rehearsal

Run `tests/isolation/check` on an isolated Linux development host with
unprivileged user and network namespaces, iproute2, util-linux, nftables
and Python. The test creates no persistent interfaces or firewall entries.
It loads the same table twice and uses a second namespace for incoming
packets. The synthetic worker addresses exercise local output only.

The operator owns this fixture separately from timed bans. The fixed port
30443 must be reserved. Check that the table name is unused before any
adoption. The LAN interface is an operator input on each of the five nodes.
Priority -150 filters before destination translation. Local output checks
include connections bound to a bridge address. The rules trust gateway IP
identity on the selected LAN and require upstream anti-spoofing. They cannot
recover identity already lost upstream. Direct pod traffic is outside scope.

For a future authorized host trial, require a reviewed early boot load
before K3s or the gateway can start, persist through firewall reloads,
and test after reboot. Account for every worker address and non-LAN path
including forwarding through another node before translation. Test the
actual interfaces and IPv6 availability. Withdraw the Service before
removing any restrictions. Do not change the core ban table. See the
[acceptance procedure](../k3s/README.md) for stop and rollback criteria.
