.PHONY: build release test fmt fmt-check clippy check doctor demo clean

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

doctor: build
	./target/debug/aegis doctor

demo: build
	./target/debug/aegis tools validate
	./target/debug/aegis run nmap --profile top1000 --target 192.0.2.10 --dry-run

clean:
	cargo clean
