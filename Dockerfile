# Runs the ELN in the cloud. The cloud host provides HTTPS and a persistent disk mounted at /data.
# DEMO VERSION: demo-data/demo-backup.zip is baked into the image and reloaded on every start (ELN_DEMO=1),
# so a free Render instance (no persistent disk) always comes back with the same accounts and reports.
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 ELN_HTTPS=0 ELN_TRUST_PROXY=1 ELN_DATA_DIR=/data TZ=America/Los_Angeles PORT=8080 ELN_DEMO=1
RUN apt-get update && apt-get install -y --no-install-recommends tzdata && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY server.py index.html student.html teacher.html ./
COPY demo-data ./demo-data
EXPOSE 8080
CMD ["python", "server.py"]
