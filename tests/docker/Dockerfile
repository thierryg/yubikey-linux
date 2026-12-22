# Validation image: a pristine distribution plus the bare tools any real
# installation already has (tar, procps, findutils). The project is copied in;
# validate.sh runs the installer, exercises the configurator and uninstalls.
ARG BASE=debian:12
FROM ${BASE}
ARG BASE
ENV LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 NO_COLOR=1 TERM=dumb
RUN set -e; \
    if command -v apt-get >/dev/null; then \
        apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            tar procps findutils ca-certificates python3 >/dev/null && rm -rf /var/lib/apt/lists/*; \
    elif command -v dnf >/dev/null; then \
        dnf -y -q install tar procps-ng findutils python3 util-linux >/dev/null && dnf clean all >/dev/null; \
    elif command -v emerge >/dev/null; then \
        echo 'FEATURES="-sandbox -usersandbox -ipc-sandbox -network-sandbox -pid-sandbox"' >> /etc/portage/make.conf; \
    fi
COPY . /src
WORKDIR /src
ENTRYPOINT ["bash", "/src/tests/docker/validate.sh"]
