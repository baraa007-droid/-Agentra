FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8765 AGENTRA_DB=/data/agentra.db
WORKDIR /app
COPY server.py providers.py integrations.py ./
COPY static ./static
COPY eval ./eval
COPY tests ./tests
COPY tools ./tools
RUN useradd --create-home agentra && mkdir -p /data && chown -R agentra:agentra /app /data
USER agentra
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=2)"
CMD ["python3", "server.py"]
