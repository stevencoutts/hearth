FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt app.py index.html ./
COPY hearth ./hearth
COPY static ./static
RUN pip install --no-cache-dir -r requirements.txt \
 && mkdir -p /app/data && chown nobody:nogroup /app/data

EXPOSE 8080
USER nobody
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/status', timeout=4)"
CMD ["python", "-u", "app.py"]
