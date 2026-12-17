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
