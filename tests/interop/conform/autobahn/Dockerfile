# Autobahn|Testsuite for the host's own architecture, which the harness
# builds and runs on every host.
#
# The published image (AUTOBAHN_IMAGE in tools/harness/conform.odin) is
# linux/amd64 only; on an arm64 host it runs under user-mode emulation,
# where wstest (PyPy, a JIT) now and then dies of SIGSEGV. This is
# upstream's docker/Dockerfile (crossbario/autobahn-testsuite at 6ed6f43,
# the commit the published image was built from) on the same multi-arch
# base, with every package pinned to the version in the published image
# and the testsuite wheel copied out of it, so both run the same wstest.

# Only a file is copied from this stage; nothing in it runs.
FROM --platform=linux/amd64 crossbario/autobahn-testsuite@sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074 AS published

# PyPy 7.3.20 (Python 2.7.18) on Debian Bullseye, the published image's base.
FROM pypy:2.7-7.3.20-bullseye@sha256:3164eef9333b814d8cc2fef87c6d65bcdd78ae95e515bf91d4797671c9b933ac

ENV DEBIAN_FRONTEND=noninteractive
ENV NODE_PATH=/usr/local/lib/node_modules/
COPY constraints.txt /constraints.txt

RUN ln -s /usr/local/bin/pypy /usr/local/bin/python
RUN pip install 'pip==20.3.4' 'setuptools==44.0.0' 'wheel==0.36.2'
RUN pip install -c /constraints.txt pycparser incremental
RUN pip install -c /constraints.txt pyOpenSSL cryptography
RUN pip install -c /constraints.txt --no-build-isolation Twisted

RUN mkdir /wheels
COPY --from=published /wheels/autobahntestsuite-latest-py2-none-any.whl /wheels/
RUN pip install -c /constraints.txt --no-build-isolation /wheels/autobahntestsuite-latest-py2-none-any.whl

# Two changes to wstest, each off unless the harness turns it on
# (patch_wstest.py): WSTEST_TIMER_SCALE stretches its per-case wall-clock
# budgets, and WSTEST_SEQUENTIAL_PORTS never opens two connections of a
# run from the same source port.
COPY patch_wstest.py /patch_wstest.py
RUN python /patch_wstest.py && rm /patch_wstest.py

WORKDIR /
EXPOSE 9001
CMD ["wstest", "--mode", "fuzzingserver", "--spec", "/config/fuzzingserver.json"]
