# C# bindings for RGB Lib

This project is used to create C# bindings for the Rust [rgb-lib] library.

The API surface is generated from the same UniFFI definitions used by the Kotlin, Python and
Swift bindings ([bindings/uniffi]), using the [uniffi-bindgen-cs] generator. No C# FFI layer is
maintained by hand.

## Version pairing

| Component            | Version              |
| -------------------- | -------------------- |
| `uniffi` (Rust crate) | `0.33`              |
| `uniffi-bindgen-cs`  | `0.13.0+v0.33.0`     |
| target framework     | `net8.0`             |

The generator version tracks the `uniffi-rs` version used by [bindings/uniffi]. Bump both together.
At the time of writing `0.13.0+v0.33.0` is only available from the upstream
[uniffi-rs 0.33 upgrade PR][cs-pr-198]; the Dockerfile pins its commit until a release exists.

## Prerequisites

Docker only. Rust, the generator and the .NET SDK all live in the project image; nothing is
installed on the host.

## Build

From this directory:

```sh
make docker-image   # once, builds the toolchain image
make generate       # builds librgblibuniffi and writes generated/*.cs
make build          # compiles RgbLib.dll
```

`make` runs the whole flow through a long-lived container named `rgb-lib-csharp-dev`. The repository
tree is streamed into it, so no bind mounts are required. Cargo output is kept in the
`rgb-lib-csharp-cargo` volume.

Generated code is not committed: `generated/` is ignored, and `make generate` copies it back into
the working tree for inspection.

## Usage

```csharp
using RgbLib;

var keys = RgbLibMethods.GenerateKeys(BitcoinNetwork.Regtest, WitnessVersion.Taproot);
using var wallet = new Wallet(
    new WalletData
    {
        DataDir = "/tmp/rgb-wallet",
        BitcoinNetwork = BitcoinNetwork.Regtest,
        DatabaseType = DatabaseType.Sqlite,
        MaxAllocationsPerUtxo = 25,
    },
    keys);

Console.WriteLine(wallet.GetAddress());
```

The native library must be discoverable at runtime. Either copy `librgblibuniffi.so`
(`rgblibuniffi.dll` on Windows) next to your assembly, or point the loader at it:

```sh
export LD_LIBRARY_PATH=/path/to/bindings/uniffi/target/release   # Linux
DYLD_LIBRARY_PATH=/path/to/bindings/uniffi/target/release        # macOS
```

If the library is missing, the first call throws `DllNotFoundException` mentioning
`rgblibuniffi`.

## Smoke tests

Offline (no services, no network):

```sh
make smoke-offline
```

Regtest (needs the services from [tests/compose.yaml]):

```sh
make regtest-start
make smoke-regtest
make regtest-stop
```

`smoke-regtest` expects the regtest bitcoind, electrs and rgb-proxy services to be reachable. Endpoints
are read from `BITCOIND_RPC_URL`, `ELECTRUM_URL` and `PROXY_URL`, with `host.docker.internal` defaults.
bitcoind authentication uses `BITCOIND_RPC_COOKIE` (`__cookie__:<password>`) or
`BITCOIND_RPC_USER` / `BITCOIND_RPC_PASSWORD`; the cookie can be printed with:

```sh
docker compose -f ../tests/compose.yaml exec -T bitcoind cat /srv/app/.bitcoin/regtest/.cookie
```

[rgb-lib]: https://github.com/RGB-Tools/rgb-lib
[bindings/uniffi]: ../uniffi
[uniffi-bindgen-cs]: https://github.com/NordSecurity/uniffi-bindgen-cs
[cs-pr-198]: https://github.com/NordSecurity/uniffi-bindgen-cs/pull/198
[tests/compose.yaml]: ../../tests/compose.yaml
