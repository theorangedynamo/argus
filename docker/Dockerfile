FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 1000 -m -s /usr/sbin/nologin appuser

WORKDIR /app
COPY app.py auth.py store.py dns_service.py mcp_service.py crowdsec_service.py index.html login.html world.js VERSION ./
COPY tools/ ./tools/

EXPOSE 8099
CMD ["python", "app.py"]
