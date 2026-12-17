#!/bin/bash
TAG=$1; PROTO=$2; N=$3; SERVER_ARGS=$4; DRIVER_ARGS=$5
cd "${LT:-/tmp/lt}"
mkdir -p logs
ulimit -n 1048576
rm -f stop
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
  echo "mon t=$(date +%s) $(free -m | awk 'NR==2{print "vm_used_mb="$3" vm_avail_mb="$7}') drv_rss_kb=$(awk '/VmRSS/{print $2}' /proc/$DRV/status 2>/dev/null) srv: $(tail -1 logs/srv-$TAG.log | cut -c1-160)"
done
wait $DRV
echo "driver exit $?"
sleep 20
touch stop
wait $SRV
echo "server exit $?"
grep -v '^stat' logs/srv-$TAG.log | cut -c1-900
cat logs/drv-$TAG.log | grep -v '^ramping\|^holding'
