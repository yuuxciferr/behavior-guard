#!/bin/bash
# Make every address in the world lead to server.py, then give up our powers.
set -eu
# "Every IPv4 address belongs to this machine."
ip route add local default dev lo
# "Whatever port was asked for, hand the connection to our server."
iptables -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 61053
iptables -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 -j REDIRECT --to-ports 61080
exec setpriv --reuid 65534 --regid 65534 --clear-groups --inh-caps=-all \
  python3 -u /server.py /log
