# Sandbox for the scanners. One of them hands an LLM a shell tool, so nothing runs on the host.
FROM python:3.11.15-slim-bookworm
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /lock/requirements-servers.txt
COPY requirements-snyk.txt requirements-cisco.txt requirements-aig.txt /lock/
# Separate venvs: snyk-agent-scan pins mcp 1.30.0, the test servers need mcp 2.3.0.
RUN for n in servers snyk cisco aig; do \
      python -m venv /opt/venvs/$n && /opt/venvs/$n/bin/pip install -q -r /lock/requirements-$n.txt || exit 1; \
    done
RUN useradd -m scanner
USER scanner
WORKDIR /scan
