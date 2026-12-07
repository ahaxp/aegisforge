.PHONY: build release test fmt fmt-check clippy check doctor demo clean \
	nextest deny audit cov bench fuzz-parsers fuzz-pcap

build:
	cargo build

release:
	cargo build --release --locked

test:
	cargo test --workspace

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

clippy:
	cargo clippy --workspace --all-targets

check: fmt-check clippy test

# Faster parallel run of the whole suite (cargo install cargo-nextest).
nextest:
	cargo nextest run --workspace

# Supply chain: licences, duplicate crates, sources, advisories.
deny:
	cargo deny check

audit:
	cargo audit

# Line coverage with the roadmap targets: scope/runner 90%, parsers 80%.
cov:
	cargo llvm-cov --workspace --json --output-path coverage.json
	python3 scripts/coverage_gate.py coverage.json

bench:
	cargo bench -p aegis-pcap --bench capture

# Parser and capture fuzzing (requires nightly and cargo-fuzz).
fuzz-parsers:
	cargo +nightly fuzz run parsers

fuzz-pcap:
	cargo +nightly fuzz run pcap

doctor: build
	./target/debug/aegis doctor

demo: build
	./target/debug/aegis tools validate
	./target/debug/aegis run nmap --profile top1000 --target 192.0.2.10 --dry-run

clean:
	cargo clean
