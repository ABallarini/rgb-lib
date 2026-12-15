IMAGE     ?= rgb-lib-csharp
CONTAINER ?= rgb-lib-csharp-dev
CARGO_VOL ?= rgb-lib-csharp-cargo
REPO      := $(abspath $(CURDIR)/../..)
LIB_DIR   := /cargo/target/release
RUN       := docker exec -w /work $(CONTAINER)
RUN_SMOKE := docker exec -w /work \
	-e LD_LIBRARY_PATH=$(LIB_DIR) \
	-e BITCOIND_RPC_URL=$${BITCOIND_RPC_URL:-http://host.docker.internal:18443} \
	-e BITCOIND_RPC_COOKIE \
	-e BITCOIND_RPC_USER \
	-e BITCOIND_RPC_PASSWORD \
	-e ELECTRUM_URL=$${ELECTRUM_URL:-tcp://host.docker.internal:50001} \
	-e PROXY_URL=$${PROXY_URL:-rpc://host.docker.internal:3000/json-rpc} \
	$(CONTAINER)

default: all
all: generate build smoke-offline

docker-image:
	docker build -t $(IMAGE) .

container:
	@docker inspect $(CONTAINER) >/dev/null 2>&1 || docker run -d --name $(CONTAINER) \
		-v $(CARGO_VOL):/cargo \
		--add-host=host.docker.internal:host-gateway \
		-w /work $(IMAGE) sleep infinity

sync: container
	tar -C $(REPO) -cf - \
		--exclude=target --exclude=.git \
		--exclude=./bindings/csharp/generated --exclude=./bindings/csharp/bin --exclude=./bindings/csharp/obj \
		--exclude=./bindings/csharp/smoke/bin --exclude=./bindings/csharp/smoke/obj \
		. | docker exec -i $(CONTAINER) tar -C /work -xf -

rust-build: sync
	$(RUN) cargo build --release --manifest-path bindings/uniffi/Cargo.toml

generate: rust-build
	$(RUN) uniffi-bindgen-cs bindings/uniffi/src/rgb-lib.udl \
		--config bindings/csharp/uniffi.toml --out-dir bindings/csharp/generated
	docker exec $(CONTAINER) tar -C /work/bindings/csharp/generated -cf - . | tar -C bindings/csharp/generated -xf -

build: generate
	$(RUN) dotnet build -c Release bindings/csharp/RgbLib.csproj

smoke-offline: build
	$(RUN_SMOKE) dotnet run -c Release --project bindings/csharp/smoke -- offline

regtest-start:
	$(REPO)/tests/regtest.sh prepare_bindings_examples_environment

regtest-stop:
	$(REPO)/tests/regtest.sh stop_services

smoke-regtest: build
	$(RUN_SMOKE) dotnet run -c Release --project bindings/csharp/smoke -- regtest

shell: container sync
	docker exec -it -w /work $(CONTAINER) bash

clean:
	docker exec $(CONTAINER) rm -rf /work/bindings/csharp/generated /work/bindings/csharp/bin /work/bindings/csharp/obj
	rm -rf generated bin obj smoke/bin smoke/obj

.PHONY: default all docker-image container sync rust-build generate build smoke-offline smoke-regtest regtest-start regtest-stop shell clean
