FROM python:3.12.12-slim@sha256:f3fa41d74a768c2fce8016b98c191ae8c1bacd8f1152870a3f9f87d350920b7c

LABEL org.opencontainers.image.title="arvan-s3-nexus-metafix" \
      org.opencontainers.image.description="S3 re-signing gateway that renames dotted x-amz-meta-* headers for Arvan Object Storage" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/miadabdi/arvan-s3-nexus-metafix"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --chmod=0644 s3-resign-gateway.py /app/s3-resign-gateway.py
USER 65534:65534
EXPOSE 9000
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=6 \
  CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/_gateway/health' % os.environ.get('S3GW_PORT', '9000'), timeout=3)"]
CMD ["python", "-u", "/app/s3-resign-gateway.py"]
