FROM python:3.15-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017

ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt app.py index.html ./
COPY hearth ./hearth
COPY static ./static
RUN python -m pip install --no-cache-dir --upgrade "pip==26.3.1" \
 && python -m pip install --no-cache-dir -r requirements.txt \
 && mkdir -p /app/data && chown nobody:nogroup /app/data

EXPOSE 8080
USER nobody
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/status', timeout=4)"
CMD ["python", "-u", "app.py"]
