# Public runtime only. Build separately, then pin and deliver the resulting image
# through the operator's reviewed TEST artifact route before admitting a pack.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends apache2-bin media-types python3 \
    && rm -rf /var/lib/apt/lists/*
USER 65534:65534
