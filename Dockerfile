# --- Stage 1: build CSS with the Tailwind standalone CLI (no Node needed) ---
# CSS is platform independent, so this stage always runs natively.
FROM --platform=$BUILDPLATFORM python:3.12-slim AS assets
ARG BUILDARCH
ARG TAILWIND_VERSION=v4.1.17
WORKDIR /src
RUN python -c "import os, urllib.request as u; \
a = {'amd64': 'x64', 'arm64': 'arm64'}[os.environ.get('BUILDARCH') or 'amd64']; \
u.urlretrieve(f'https://github.com/tailwindlabs/tailwindcss/releases/download/${TAILWIND_VERSION}/tailwindcss-linux-{a}', '/usr/local/bin/tailwindcss'); \
import io, zipfile; z = zipfile.ZipFile(io.BytesIO(u.urlopen('https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip').read())); open('/src/InterVariable.woff2', 'wb').write(z.read('web/InterVariable.woff2'))" \
 && chmod +x /usr/local/bin/tailwindcss
COPY app/templates app/templates
COPY app/static app/static
RUN tailwindcss -i app/static/input.css -o app/static/app.css --minify

# --- Stage 2: runtime ---
FROM python:3.12-slim
ARG VERSION=dev
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 ROOTPULSE_DB=/data/rootpulse.db ROOTPULSE_VERSION=$VERSION
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY --from=assets /src/app/static/app.css app/static/app.css
COPY --from=assets /src/InterVariable.woff2 app/static/InterVariable.woff2
VOLUME /data
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
