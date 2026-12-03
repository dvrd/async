# The two changes this image makes to the published wstest, applied once
# at build time to autobahntestsuite/fuzzing.py. Each is off unless its
# environment variable is set, so unset this is the published wstest.
#
# WSTEST_TIMER_SCALE multiplies the per-case wall-clock budgets of the
# fuzzing peer: killAfter (fail the connection if the case is still open
# after N seconds; 0.5 to 10 s) and closeAfter (close after N seconds,
# waiting for answers until then; 1 to 3 s and WAITSECS).
#
# WSTEST_SEQUENTIAL_PORTS=1 makes the fuzzing client open each case's
# connection from the next free port of the ephemeral range, starting at a
# random one, so a run never opens two connections from the same port.
# Colima's user-mode network (gvisor-tap-vsock) proxies a container's
# connections to the host through a gVisor TCP stack. When the server
# closes first, as a websocket server does, that stack holds the
# connection in TIME_WAIT for 60 s, while Linux in the VM, the passive
# closer, frees the port at once and may pick it again for the same
# server; gVisor then drops that SYN without an answer, because its
# TIME_WAIT hands a new SYN only to a listening endpoint and the proxy
# has none, and wstest gives up after 30 s ("User timeout caused
# connection failure") and skips every case left.
import io, os, sys

path = os.path.join(os.path.dirname(__import__("autobahntestsuite").__file__), "fuzzing.py")
source = io.open(path, encoding="utf-8").read()
edits = [
    (u"import os, json, binascii, time, textwrap, pkg_resources\n",
     u"import os, json, binascii, time, textwrap, pkg_resources\n"
     u"TIMER_SCALE = float(os.environ.get('WSTEST_TIMER_SCALE', '1'))\n"),
    (u"reactor.callLater(delay, self.executeKillAfter)",
     u"reactor.callLater(delay * TIMER_SCALE, self.executeKillAfter)"),
    (u"reactor.callLater(delay, self.executeCloseAfter)",
     u"reactor.callLater(delay * TIMER_SCALE, self.executeCloseAfter)"),
    (u"from autobahn.twisted.websocket import connectWS, listenWS\n",
     u"from autobahn.twisted.websocket import connectWS as _connectWS, listenWS\n"
     u"\n"
     u"def _next_source_port(state = {}):\n"
     u"   import random, socket\n"
     u"   if not state:\n"
     u"      low, high = [int(n) for n in open('/proc/sys/net/ipv4/ip_local_port_range').read().split()]\n"
     u"      state.update(low = low, size = high - low + 1, next = random.randrange(high - low + 1))\n"
     u"   for _ in range(state['size']):\n"
     u"      port = state['low'] + state['next']\n"
     u"      state['next'] = (state['next'] + 1) % state['size']\n"
     u"      probe = socket.socket()\n"
     u"      try:\n"
     u"         probe.bind(('', port))\n"
     u"         return port\n"
     u"      except socket.error:\n"
     u"         pass\n"
     u"      finally:\n"
     u"         probe.close()\n"
     u"   raise RuntimeError('no free source port')\n"
     u"\n"
     u"def connectWS(factory, contextFactory = None, timeout = 30, bindAddress = None):\n"
     u"   if bindAddress is None and os.environ.get('WSTEST_SEQUENTIAL_PORTS') == '1':\n"
     u"      bindAddress = ('', _next_source_port())\n"
     u"   return _connectWS(factory, contextFactory, timeout, bindAddress)\n"),
    # The next case reconnects through the same connector, which keeps
    # its bind address: give it the next port.
    (u"         connector.connect()\n",
     u"         if os.environ.get('WSTEST_SEQUENTIAL_PORTS') == '1':\n"
     u"            connector.bindAddress = ('', _next_source_port())\n"
     u"         connector.connect()\n"),
]
for old, new in edits:
    if source.count(old) != 1:
        sys.exit("patch_wstest: %r not found exactly once in %s" % (old, path))
    source = source.replace(old, new)
io.open(path, "w", encoding="utf-8").write(source)
