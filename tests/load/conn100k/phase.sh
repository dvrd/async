#!/bin/bash
TAG=$1; PROTO=$2; N=$3; SERVER_ARGS=$4; DRIVER_ARGS=$5; DRAIN=${DRAIN:-20}
cd "${LT:-/tmp/lt}"
mkdir -p logs
ulimit -n 1048576
rm -f stop
udp() { awk 'NR>1 && $2 ~ /:20FB$/ {d+=$NF} END {print "udp_drops=" d+0}' /proc/net/udp; }
held() { tail -1 logs/srv-$TAG.log | grep -o ' h3=[0-9]* h3s=[0-9,]*\| h3.connection=[0-9/]*' | tr -d '\n'; }
taskset -c 0-3 ./server workers=4 port=8443 stop=$PWD/stop $SERVER_ARGS > logs/srv-$TAG.log 2>&1 &
SRV=$!
for k in $(seq 1 600); do grep -q '^begin\|server_begin\|rror' logs/srv-$TAG.log && break; sleep 0.1; done
head -2 logs/srv-$TAG.log
grep -q '^begin' logs/srv-$TAG.log || { echo "server failed"; cat logs/srv-$TAG.log; kill $SRV; exit 1; }
sleep 2
free -m | sed -n 2p
taskset -c 4-7 ./driver proto=$PROTO port=8443 conns=$N $DRIVER_ARGS > logs/drv-$TAG.log 2>&1 &
DRV=$!
while kill -0 $DRV 2>/dev/null; do
  sleep 5
  echo "mon t=$(date +%s) $(free -m | awk 'NR==2{print "vm_used_mb="$3" vm_avail_mb="$7}') drv_rss_kb=$(awk '/VmRSS/{print $2}' /proc/$DRV/status 2>/dev/null) $(udp) srv: $(tail -1 logs/srv-$TAG.log | cut -c1-160)$(held)"
done
wait $DRV
echo "driver exit $?"
for k in $(seq 1 $((DRAIN / 2))); do sleep 2; echo "drain t=$(date +%s) $(udp)$(held)"; done
touch stop
wait $SRV
echo "server exit $?"
grep -v '^stat' logs/srv-$TAG.log | cut -c1-900
cat logs/drv-$TAG.log | grep -v '^ramping\|^holding'
