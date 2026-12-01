# 2026-11-03 09:02:28 by RouterOS 7.25
# software id = X8H0-NMVP
#
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] disable-running-check=no
set [ find default-name=ether3 ] disable-running-check=no
set [ find default-name=ether4 ] disable-running-check=no
/ip address
add address=10.0.10.1/24 interface=ether3 network=10.0.10.0
add address=10.0.30.1/24 interface=ether2 network=10.0.30.0
add address=10.0.20.1/24 interface=ether4 network=10.0.20.0
/ip dhcp-client
add interface=ether1 name=client1
/ip firewall filter
add action=accept chain=forward connection-state=established,related
add action=accept chain=forward dst-address=10.0.20.0/24 dst-port=22,80,443 \
    log=yes log-prefix=ATT-DMZ-ALLOW protocol=tcp src-address=10.0.30.0/24
add action=drop chain=forward dst-address=10.0.10.0/24 log=yes log-prefix=\
    ATT-LAN-DROP src-address=10.0.30.0/24
add action=accept chain=forward dst-address=10.0.10.2 dst-port=514 protocol=\
    udp src-address=10.0.20.0/24
add action=drop chain=forward dst-address=10.0.10.0/24 log=yes log-prefix=\
    DMZ-LAN-DROP src-address=10.0.20.0/24
/ip firewall nat
add action=masquerade chain=srcnat out-interface=ether1
/system logging action
set 3 remote=10.0.10.2
/system logging
add action=remote topics=firewall
add action=remote topics=system
add action=remote topics=account
add action=remote topics=info
