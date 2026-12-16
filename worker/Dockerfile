FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

ARG RULESETS="python secrets owasp-top-ten bandit"
RUN mkdir -p /opt/rules \
 && for r in $RULESETS; do curl -fsSL "https://semgrep.dev/c/p/$r" -o "/opt/rules/$r.yml" || exit 1; done

COPY rules/*.yml /opt/rules/
COPY app ./app

RUN useradd --no-create-home --uid 10001 scanner
ENV PYTHONUNBUFFERED=1 HOME=/tmp RULES_DIR=/opt/rules WORK_DIR=/tmp/scans
VOLUME ["/tmp"]
USER scanner
CMD ["python", "-m", "app.main"]
