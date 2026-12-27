FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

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
