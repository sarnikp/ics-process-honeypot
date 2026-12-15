FROM python:3.12-slim

LABEL org.opencontainers.image.title="ics-process-honeypot" \
      org.opencontainers.image.description="Process-aware Modbus/TCP ICS honeypot (lab / research use)" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app

RUN groupadd --system --gid 10001 honeypot \
 && useradd --system --uid 10001 --gid honeypot --no-create-home --shell /usr/sbin/nologin honeypot \
 && mkdir -p /var/log/ics-honeypot && chown honeypot:honeypot /var/log/ics-honeypot

WORKDIR /app
# Standard library only: nothing to pip install, nothing to fetch at build time.
COPY ics_honeypot ./ics_honeypot
COPY config/honeypot.toml /etc/ics-honeypot/honeypot.toml

VOLUME ["/var/log/ics-honeypot"]
USER honeypot
EXPOSE 5020
# Healthy while the process loop keeps writing its periodic process_state event.
# (A TCP probe would show up as a fake "attacker" session in the logs.)
HEALTHCHECK --interval=60s --timeout=3s --start-period=90s \
  CMD python -c "import os,sys,time;sys.exit(time.time()-os.path.getmtime('/var/log/ics-honeypot/events.jsonl')>150)"
ENTRYPOINT ["python", "-m", "ics_honeypot", "--config", "/etc/ics-honeypot/honeypot.toml"]
