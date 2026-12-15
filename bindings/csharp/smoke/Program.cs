using RgbLib;

namespace RgbLibSmoke;

internal static class Program
{
    private static int Main(string[] args)
    {
        var mode = args.Length > 0 ? args[0] : "offline";
        try
        {
            return mode switch
            {
                "offline" => Offline(),
                "regtest" => Regtest(),
                _ => Fail($"unknown mode: {mode}"),
            };
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"FAIL {Describe(e)}");
            return 1;
        }
    }

    private static int Offline()
    {
        var keys = RgbLibMethods.GenerateKeys(BitcoinNetwork.Regtest, WitnessVersion.Taproot);
        Check(!string.IsNullOrWhiteSpace(keys.Mnemonic), "generate_keys returns mnemonic");
        Console.WriteLine($"keys mnemonic={keys.Mnemonic.Split(' ')[0]}... fingerprint={keys.MasterFingerprint}");

        var dir = TempDir("offline");
        using (var wallet = NewWallet(dir, keys))
        {
            var address = wallet.GetAddress();
            Check(address.StartsWith("bcrt1"), $"get_address returns regtest address {address}");

            var assets = wallet.ListAssets(Array.Empty<AssetSchema>());
            Check((assets.Nia?.Length ?? 0) == 0, "list_assets is empty on a new wallet");

            ExpectError<RgbLibException.AssetNotFound>(
                () => wallet.GetAssetBalance("0000000000000000000000000000000000000000000000000000000000000000"),
                "unknown asset raises the typed AssetNotFound error");
        }

        var restored = RgbLibMethods.RestoreKeys(BitcoinNetwork.Regtest, keys.Mnemonic, WitnessVersion.Taproot);
        Check(restored.Xpub == keys.Xpub && restored.AccountXpubColored == keys.AccountXpubColored,
            "restore_keys reproduces the generated keys");

        ExpectError<RgbLibException>(
            () => RgbLibMethods.RestoreKeys(BitcoinNetwork.Regtest, "abandon abandon", WitnessVersion.Taproot),
            "invalid mnemonic raises a typed RgbLibException");

        Console.WriteLine("PASS offline");
        return 0;
    }

    private static int Regtest()
    {
        var rpc = new BitcoindRpc(Env("BITCOIND_RPC_URL", "http://host.docker.internal:18443"));
        var electrumUrl = Env("ELECTRUM_URL", "tcp://host.docker.internal:50001");
        var endpoints = new[] { Env("PROXY_URL", "rpc://host.docker.internal:3000/json-rpc") };

        EnsureMiner(rpc);

        var keysA = RgbLibMethods.GenerateKeys(BitcoinNetwork.Regtest, WitnessVersion.Taproot);
        using var walletA = NewWallet(TempDir("regtest-a"), keysA);
        var onlineA = GoOnline(walletA, electrumUrl, "A");

        var addressA = walletA.GetAddress();
        var fundingTxid = rpc.CallWallet("miner", "sendtoaddress", addressA, 0.01m).GetString();
        Mine(rpc, 1);
        Console.WriteLine($"funded A {addressA} txid={fundingTxid}");

        var utxos = walletA.CreateUtxos(onlineA, false, 25, null, 1, false);
        Check(utxos > 0, $"create_utxos created={utxos}");
        Mine(rpc, 1);

        var asset = walletA.IssueAssetNia("SMOKE", "Smoke Test", 0, new ulong[] { 100 });
        var assetId = asset.AssetId;
        Check(!string.IsNullOrWhiteSpace(assetId), $"issue_asset_nia asset_id={assetId}");
        Mine(rpc, 1);

        var keysB = RgbLibMethods.GenerateKeys(BitcoinNetwork.Regtest, WitnessVersion.Taproot);
        using var walletB = NewWallet(TempDir("regtest-b"), keysB);
        var onlineB = GoOnline(walletB, electrumUrl, "B");

        var addressB = walletB.GetAddress();
        var fundingTxidB = rpc.CallWallet("miner", "sendtoaddress", addressB, 0.01m).GetString();
        Mine(rpc, 1);
        var utxosB = walletB.CreateUtxos(onlineB, false, 25, null, 1, false);
        Check(utxosB > 0, $"receiver create_utxos created={utxosB}");
        Mine(rpc, 1);
        Console.WriteLine($"funded B {addressB} txid={fundingTxidB}");

        var expiration = (ulong)DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();
        var sendExpiration = (ulong)DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeSeconds();
        var receive = walletB.BlindReceive(
            onlineB, null, new Assignment.Fungible(30), ReceiveAmountPolicy.Exact,
            expiration, endpoints, 1, null, null);
        Check(!string.IsNullOrWhiteSpace(receive.Invoice), $"blind_receive recipient_id={receive.RecipientId}");

        var recipient = new Recipient(
            receive.RecipientId, null, new Assignment.Fungible(30), endpoints,
            receive.PublicKey, Encryption.Optional, receive.ExpirationTimestamp);
        var recipientMap = new Dictionary<string, Recipient[]> { [assetId] = new[] { recipient } };
        var sent = walletA.Send(onlineA, recipientMap, false, 1, 1, sendExpiration, endpoints[0]);
        Check(!string.IsNullOrWhiteSpace(sent.Txid), $"send txid={sent.Txid}");

        var refreshB1 = walletB.Refresh(onlineB, null, Array.Empty<RefreshFilter>(), false);
        Console.WriteLine($"receiver refresh #1 entries={refreshB1.Count}");
        var refreshA1 = walletA.Refresh(onlineA, null, Array.Empty<RefreshFilter>(), false);
        Console.WriteLine($"sender refresh #1 entries={refreshA1.Count}");
        Mine(rpc, 1);

        walletB.Refresh(onlineB, null, Array.Empty<RefreshFilter>(), false);
        walletA.Refresh(onlineA, null, Array.Empty<RefreshFilter>(), false);

        var balanceA = walletA.GetAssetBalance(assetId);
        var balanceB = walletB.GetAssetBalance(assetId);
        Check(balanceB.Settled == 30, $"receiver settled balance={balanceB.Settled}");
        Check(balanceA.Settled == 70, $"sender settled balance={balanceA.Settled}");

        var broadcast = refreshA1.Concat(refreshB1).Count(t => t.Value.Failure is not null);
        Check(broadcast == 0, $"refresh reported {broadcast} transfer failures");

        Console.WriteLine($"asset_id={assetId} txid={sent.Txid} A={balanceA.Settled} B={balanceB.Settled}");
        Console.WriteLine("PASS regtest");
        return 0;
    }

    private static Online GoOnline(Wallet wallet, string electrumUrl, string label)
    {
        var online = wallet.GoOnline(new OnlineOptions(
            new IndexerConfig.Electrum(electrumUrl),
            SkipConsistencyCheck: false,
            VanillaSyncLookback: 20,
            FailedWitnessReceiveGraceSecs: 604800,
            ProxyAuthKeys: new Dictionary<string, string>(),
            EvmChains: new Dictionary<ulong, EvmChain>()));
        Check(online.Id > 0, $"wallet {label} online id={online.Id}");
        return online;
    }

    private static Wallet NewWallet(string dir, Keys keys)
    {
        Directory.CreateDirectory(dir);
        var walletData = new WalletData(
            DataDir: dir,
            BitcoinNetwork: BitcoinNetwork.Regtest,
            DatabaseType: DatabaseType.Sqlite,
            MaxAllocationsPerUtxo: 25,
            SupportedSchemas: new[]
            {
                AssetSchema.Nia, AssetSchema.Uda, AssetSchema.Cfa, AssetSchema.Ifa, AssetSchema.Bfa,
            },
            AllowRecklessSchemas: false,
            AddressReuseVanilla: false,
            AddressReuseColoredAuto: false);
        var singlesigKeys = new SinglesigKeys(
            AccountXpubVanilla: keys.AccountXpubVanilla,
            AccountXpubColored: keys.AccountXpubColored,
            VanillaKeychain: null,
            MasterFingerprint: keys.MasterFingerprint,
            Mnemonic: keys.Mnemonic,
            WitnessVersion: keys.WitnessVersion);
        return new Wallet(walletData, singlesigKeys);
    }

    private static void EnsureMiner(BitcoindRpc rpc)
    {
        try
        {
            rpc.Call("createwallet", "miner");
        }
        catch (InvalidOperationException)
        {
            try
            {
                rpc.Call("loadwallet", "miner");
            }
            catch (InvalidOperationException)
            {
                // already loaded
            }
        }

        var height = rpc.Call("getblockcount").GetInt32();
        if (height < 101)
        {
            Mine(rpc, 101 - height);
        }
    }

    private static void Mine(BitcoindRpc rpc, int blocks)
    {
        var address = rpc.CallWallet("miner", "getnewaddress").GetString();
        rpc.CallWallet("miner", "generatetoaddress", blocks, address);
    }

    private static string TempDir(string label)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"rgb-smoke-{label}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string Env(string name, string fallback) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : fallback;

    private static void Check(bool condition, string what)
    {
        if (!condition)
        {
            throw new InvalidOperationException(what);
        }
        Console.WriteLine($"PASS {what}");
    }

    private static void ExpectError<T>(Action action, string what) where T : Exception
    {
        try
        {
            action();
        }
        catch (T e)
        {
            Console.WriteLine($"PASS {what} ({e.GetType().Name}: {e.Message})");
            return;
        }
        throw new InvalidOperationException($"{what}: no {typeof(T).Name} thrown");
    }

    private static string Describe(Exception e)
    {
        var parts = new List<string>();
        for (var current = e; current is not null; current = current.InnerException)
        {
            parts.Add($"{current.GetType().Name}: {current.Message}");
        }
        return string.Join(" -> ", parts);
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine($"FAIL {message}");
        return 1;
    }
}
