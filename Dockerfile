# docker build -t packetlens .
# docker run --rm -v "$PWD:/data" packetlens analyze /data/capture.pcap --html /data/report.html
FROM python:3.13-slim

LABEL org.opencontainers.image.title="PacketLens" \
      org.opencontainers.image.description="Find attacks in packet captures, mapped to MITRE ATT&CK" \
      org.opencontainers.image.source="https://github.com/Ikmal1270/packetlens" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home --uid 1000 analyst

USER analyst
WORKDIR /data
ENTRYPOINT ["packetlens"]
CMD ["--help"]
