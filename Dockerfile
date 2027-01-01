FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8765 AGENTRA_DB=/data/agentra.db
WORKDIR /app
COPY requirements-postgres.txt ./
RUN pip install --no-cache-dir -r requirements-postgres.txt
COPY server.py providers.py integrations.py database.py ./
COPY static ./static
COPY eval ./eval
COPY tests ./tests
COPY tools ./tools
COPY db ./db
RUN useradd --create-home agentra && mkdir -p /data && chown -R agentra:agentra /app /data
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=2)"
# Railway mounts the /data volume root-owned, masking the image chown above
# and causing sqlite3 "unable to open database file" for the agentra user.
# Start as root only to fix the volume ownership, then drop to agentra.
CMD ["sh", "-c", "mkdir -p \"$(dirname \"$AGENTRA_DB\")\" && chown -R agentra:agentra \"$(dirname \"$AGENTRA_DB\")\" && exec python3 -c 'import os,pwd; u=pwd.getpwnam(\"agentra\"); os.environ[\"HOME\"]=u.pw_dir; os.setgroups([]); os.setgid(u.pw_gid); os.setuid(u.pw_uid); os.execvp(\"python3\",[\"python3\",\"server.py\"])'"]
