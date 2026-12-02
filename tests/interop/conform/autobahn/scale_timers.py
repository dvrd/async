# Lets WSTEST_TIMER_SCALE stretch the two per-case wall-clock budgets of
# Autobahn|Testsuite's fuzzing peer: killAfter (fail the connection if the
# case is still open after N seconds; 0.5 to 10 s) and closeAfter (close
# after N seconds, waiting for answers until then; 1 to 3 s and WAITSECS).
# Unset, wstest behaves exactly as published. Run once at image build.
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
]
for old, new in edits:
    if source.count(old) != 1:
        sys.exit("scale_timers: %r not found exactly once in %s" % (old, path))
    source = source.replace(old, new)
io.open(path, "w", encoding="utf-8").write(source)
