FROM python:3.12-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    gnupg \
    lsb-release \
    nmap \
    postgresql-client \
    git \
    ca-certificates \
    unzip \
    sqlmap \
    docker.io \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy (pinned version + SHA-256 verification; no curl | sh)
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
RUN curl -sfL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -o /tmp/trivy.tar.gz \
    && echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy && rm /tmp/trivy.tar.gz

# Install Nuclei (pinned version + SHA-256 from the release's checksums file)
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
RUN curl -sfL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" -o /tmp/nuclei.zip \
    && echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c - \
    && unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin/ && rm /tmp/nuclei.zip

# Install Syft (pinned version + SHA-256 verification; no curl | sh)
ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
RUN curl -sfL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" -o /tmp/syft.tar.gz \
    && echo "${SYFT_SHA256}  /tmp/syft.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft && rm /tmp/syft.tar.gz

# Install ffuf (pinned version + SHA-256 from the release's checksums file)
ARG FFUF_VERSION=2.3.0
ARG FFUF_SHA256=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
RUN curl -sfL "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_amd64.tar.gz" -o /tmp/ffuf.tar.gz \
    && echo "${FFUF_SHA256}  /tmp/ffuf.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf && rm /tmp/ffuf.tar.gz

# Install Kiterunner
ARG KITERUNNER_VERSION=1.0.2
ARG KITERUNNER_SHA256=6f0b70aabf747de592445a690281897eebbc45927e9264185d34ffb11637613b
RUN curl -sfL "https://github.com/assetnote/kiterunner/releases/download/v${KITERUNNER_VERSION}/kiterunner_${KITERUNNER_VERSION}_linux_amd64.tar.gz" -o /tmp/kr.tar.gz \
    && echo "${KITERUNNER_SHA256}  /tmp/kr.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/kr.tar.gz -C /usr/local/bin kr && rm /tmp/kr.tar.gz

# Install TruffleHog (pinned version + SHA-256 verification; no curl | sh)
ARG TRUFFLEHOG_VERSION=3.100.1
ARG TRUFFLEHOG_SHA256=b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69
RUN curl -sfL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" -o /tmp/trufflehog.tar.gz \
    && echo "${TRUFFLEHOG_SHA256}  /tmp/trufflehog.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/trufflehog.tar.gz -C /usr/local/bin trufflehog && rm /tmp/trufflehog.tar.gz

# Set working directory
WORKDIR /app
ENV PYTHONPATH=/app/libs/centinela-core

# CLI security engines, each in its own virtualenv: their latest releases pin incompatible versions of shared
# libraries (semgrep vs prowler, checkov vs both), and Centinela only calls them as commands, never imports them.
# Exact versions here, not in locks/ (2026-11-05).
RUN python -m venv /opt/tools/semgrep && /opt/tools/semgrep/bin/pip install --no-cache-dir semgrep==1.184.0 && ln -s /opt/tools/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && python -m venv /opt/tools/checkov && /opt/tools/checkov/bin/pip install --no-cache-dir checkov==3.4.3 && ln -s /opt/tools/checkov/bin/checkov /usr/local/bin/checkov \
    && python -m venv /opt/tools/prowler && /opt/tools/prowler/bin/pip install --no-cache-dir prowler==5.47.0 && ln -s /opt/tools/prowler/bin/prowler /usr/local/bin/prowler

# Install Python dependencies. locks/ai.txt pins EVERY package (direct and transitive) to the versions known to work together
# (ADR-0008 #6); to upgrade on purpose, regenerate it from a tested container (see locks/README.md).
COPY locks/ai.txt /tmp/lock-ai.txt
RUN pip install --no-cache-dir -c /tmp/lock-ai.txt \
    google-genai \
    langchain \
    langchain-openai \
    langchain-postgres \
    langchain-google-vertexai \
    langchain-google-genai \
    langchain-community \
    pandas \
    plotly \
    psycopg2-binary \
    redis \
    hvac \
    python-dotenv \
    PyYAML \
    docker \
    ansible \
    passlib \
    neo4j \
    dnspython \
    xlsxwriter \
    cvss \
    ast-grep-cli

# Create non-root user for CMMI / CIS hardening compliance
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

# Set environment variables
ENV PYTHONUNBUFFERED=1

CMD ["python", "centinela.py"]
