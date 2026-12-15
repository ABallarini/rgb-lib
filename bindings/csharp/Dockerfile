FROM mcr.microsoft.com/dotnet/sdk:8.0

ARG RUST_VERSION=1.94.0
# uniffi-bindgen-cs 0.13.0+v0.33.0, from the uniffi-rs 0.33 upgrade PR (not released yet)
ARG UNIFFI_BINDGEN_CS_REV=87f91dd4dd1a62768233e34a099bd40a35c39aca

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    CARGO_TARGET_DIR=/cargo/target \
    PATH=/usr/local/cargo/bin:$PATH

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates clang cmake curl git libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}"

RUN git clone https://github.com/NordSecurity/uniffi-bindgen-cs /tmp/uniffi-bindgen-cs \
    && git -C /tmp/uniffi-bindgen-cs fetch origin pull/198/head:pr198 \
    && git -C /tmp/uniffi-bindgen-cs checkout "${UNIFFI_BINDGEN_CS_REV}" \
    && cargo install --locked --path /tmp/uniffi-bindgen-cs/bindgen \
    && rm -rf /tmp/uniffi-bindgen-cs

WORKDIR /work
