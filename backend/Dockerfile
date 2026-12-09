FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gnupg \
    && . /etc/os-release \
    && curl -fsSL "https://download.opensuse.org/repositories/security:zeek/Debian_${VERSION_ID}/Release.key" \
       | gpg --dearmor -o /usr/share/keyrings/zeek-archive-keyring.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/zeek-archive-keyring.gpg] http://download.opensuse.org/repositories/security:/zeek/Debian_${VERSION_ID}/ /" \
       > /etc/apt/sources.list.d/security-zeek.list \
    && apt-get update \
    && (apt-get install -y --no-install-recommends zeek-lts || apt-get install -y --no-install-recommends zeek) \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/opt/zeek/bin:${PATH}"

WORKDIR /app
COPY requirements.lock.txt .
RUN pip install --no-cache-dir -r requirements.lock.txt
COPY app ./app
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]