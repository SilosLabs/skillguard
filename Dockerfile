FROM python:3.12-slim-bookworm

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src

RUN pip install --no-cache-dir .

WORKDIR /scan
ENTRYPOINT ["skillguard"]
CMD ["--help"]
