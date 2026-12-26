#!/usr/bin/env bash
# Network namespaces for experiment E5 (run as root inside a Linux VM).
#
#   cli (10.10.1.1) --veth-c/veth-p-- prx (10.10.1.2 | 10.10.2.1) --veth-pb/veth-b-- be (10.10.2.2)
#
# netem shapes ONLY the client<->proxy link (both directions: delay RTT/2 and loss p on each side),
# so the internal leg stays sub-millisecond, as in a deployment where the proxy sits next to the
# legacy server. Segmentation offloads are disabled on the shaped veths so that netem sees
# MTU-sized packets (with TSO/GSO a 64 KB super-packet would be dropped or delayed as one unit).
#
#   netns.sh setup | teardown | shape <rtt_ms> <loss_pct> [rate] | show
set -euo pipefail
cmd=${1:-}
case "$cmd" in
  setup)
    for ns in cli prx be; do ip netns add $ns 2>/dev/null || true; ip -n $ns link set lo up; done
    ip link add veth-c netns cli type veth peer name veth-p netns prx
    ip link add veth-pb netns prx type veth peer name veth-b netns be
    ip -n cli addr add 10.10.1.1/24 dev veth-c
    ip -n prx addr add 10.10.1.2/24 dev veth-p
    ip -n prx addr add 10.10.2.1/24 dev veth-pb
    ip -n be  addr add 10.10.2.2/24 dev veth-b
    for x in "cli veth-c" "prx veth-p" "prx veth-pb" "be veth-b"; do set -- $x; ip -n $1 link set $2 up; done
    for x in "cli veth-c" "prx veth-p"; do set -- $x
      ip netns exec $1 ethtool -K $2 tso off gso off gro off >/dev/null 2>&1 || true; done
    for ns in cli prx be; do
      # Independent connections: do not reuse cached ssthresh/RTT from earlier connections.
      ip netns exec $ns sysctl -qw net.ipv4.tcp_no_metrics_save=1
      ip netns exec $ns sysctl -qw net.ipv4.ip_local_port_range="10000 65000"
    done
    ;;
  teardown)
    for ns in cli prx be; do ip netns del $ns 2>/dev/null || true; done ;;
  shape)
    rtt=$2; loss=$3; rate=${4:-}
    half=$(python3 -c "print($rtt/2)")
    extra=""; [ -n "$rate" ] && extra="rate $rate"
    for x in "cli veth-c" "prx veth-p"; do set -- $x
      ip netns exec $1 tc qdisc replace dev $2 root netem delay ${half}ms loss ${loss}% $extra limit 10000; done ;;
  show)
    for x in "cli veth-c" "prx veth-p"; do set -- $x; ip netns exec $1 tc qdisc show dev $2; done ;;
  *) echo "usage: $0 setup|teardown|shape <rtt_ms> <loss_pct> [rate]|show"; exit 2 ;;
esac
