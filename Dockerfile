FROM python:3.12-slim

WORKDIR /app
COPY . /app
RUN chmod -R a+rX /app/daythread \
    && pip install --no-cache-dir -e ".[crypto]"

# Run unprivileged. The only writable path at runtime is the /data volume, so a
# read-only root mount works; the CI smoke step asserts both.
ENV DAYTHREAD_HOME=/data
RUN groupadd --gid 10001 daythread \
    && useradd --uid 10001 --gid 10001 --home-dir /data --no-create-home daythread \
    && mkdir -p /data /data/relay \
    && chown 10001:10001 /data /data/relay \
    && chmod 700 /data

USER 10001:10001

EXPOSE 8765 8788
VOLUME ["/data"]

ENTRYPOINT ["dt"]
CMD ["doctor"]
