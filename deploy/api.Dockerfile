FROM python:3.13-slim
WORKDIR /app
COPY --chmod=644 backend/requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY --chmod=755 backend/ucd ucd
COPY --chmod=755 database/migrations migrations
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
CMD ["python", "-m", "ucd.main"]
