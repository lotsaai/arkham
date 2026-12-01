FROM python:slim

# A Debian revision pin breaks when trixie drops that build.
# hadolint ignore=DL3008
RUN apt-get update -qq \
    && apt-get install -qq -y --no-install-recommends tcpflow \
    && rm -rf /var/lib/apt/lists/*
