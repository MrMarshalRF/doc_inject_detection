FROM rust:1.99.1-bookworm AS build
WORKDIR /work
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
RUN cargo build --release --locked --bin doc-inject && \
    mkdir /runtime && \
    cp target/release/doc-inject /runtime/scan && \
    ldd /runtime/scan | awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | xargs -r cp --parents -L -t /runtime

FROM scratch
COPY --from=build /runtime/ /
USER 65532:65532
ENTRYPOINT ["/scan"]
CMD ["--json"]
