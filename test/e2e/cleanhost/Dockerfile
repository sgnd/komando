# A clean Linux computer for the install area of the end-to-end tests
# (checks/install.sh): Debian with only what install.sh needs (curl, tar,
# OpenSSL 3) and a person's account without sudo. The same image runs the
# release site (test/e2e/releasesite). Never use in production.
FROM debian:13-slim
RUN apt-get update -q && apt-get install -y -q --no-install-recommends curl ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash person
