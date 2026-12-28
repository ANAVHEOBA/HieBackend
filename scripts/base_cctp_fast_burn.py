"""Burn USDC on Base via CCTP V2 Fast Transfer, routed correctly through Circle's
Stellar CctpForwarder contract (so funds land in your actual wallet, not stuck in
an unowned contract-address slot -- see the postmortem: direct depositForBurn with
a bare Stellar G-address as mint_recipient gets interpreted as a Contract-type
Soroban Address with no code behind it, and is unrecoverable).

The correct approach, per Circle's docs and verified against the forwarder
contract's own validation (InvalidMintRecipient error if you get this wrong):
  - mint_recipient = destinationCaller = the CctpForwarder's own address
  - hookData = 28 zero bytes + 4-byte big-endian length + the real recipient's
    ASCII Stellar G-address (56 chars) -- 88 bytes total
  - minFinalityThreshold = 1000 (Fast Transfer, ~8-20s) with a live-queried maxFee

Still needs your keystore password for both transactions (that can't be scripted
away). Defaults to --dry-run.
"""

import argparse
import re
import subprocess
import sys
from decimal import Decimal, ROUND_CEILING
from urllib.error import HTTPError, URLError

from stellar_setup import SOURCE, public_settings, read_json

RPC_URL = "https://mainnet.base.org"
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
TOKEN_MESSENGER_V2 = "0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d"
STELLAR_DOMAIN = 27
BASE_DOMAIN = 6
FAST_FINALITY_THRESHOLD = 1000
FEES_URL = f"https://iris-api.circle.com/v2/burn/USDC/fees/{BASE_DOMAIN}/{STELLAR_DOMAIN}"

# https://developers.circle.com/cctp/references/stellar-contracts -- verified independently
FORWARDER = "CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T"


def strkey_decode(address):
    output = subprocess.run(["stellar", "strkey", "decode", address], stdout=subprocess.PIPE, text=True, check=True).stdout
    import json
    decoded = json.loads(output)
    return "0x" + next(iter(decoded.values()))


def build_hook_data(recipient_address):
    if not re.fullmatch(r"G[A-Z2-7]{55}", recipient_address):
        raise ValueError("Recipient must be a Stellar G address.")
    recipient = recipient_address.encode("ascii")
    hook = b"\x00" * 28 + len(recipient).to_bytes(4, "big") + recipient
    return "0x" + hook.hex()


def fast_transfer_fee_units(amount_units):
    fees = read_json(FEES_URL)
    rates = [Decimal(str(row["minimumFee"])) for row in fees if row["finalityThreshold"] == FAST_FINALITY_THRESHOLD]
    if len(rates) != 1:
        raise ValueError("Could not find a Fast Transfer fee quote for this route.")
    min_fee = (Decimal(amount_units) * rates[0] / Decimal(10000)).to_integral_value(rounding=ROUND_CEILING)
    return int(min_fee * Decimal("1.2"))  # 20% buffer over the live minimum


def base_balance(address):
    reply = read_json(RPC_URL, [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [address, "latest"]},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_call",
         "params": [{"to": BASE_USDC, "data": "0x70a08231" + address[2:].zfill(64)}, "latest"]},
    ])
    result = {item["id"]: int(item["result"], 16) for item in reply}
    return Decimal(result[2]) / 10**6, Decimal(result[1]) / 10**18


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--account", required=True, help="cast keystore account name")
    parser.add_argument("--amount-usdc", required=True, help="USDC amount to burn/bridge")
    parser.add_argument("--execute", action="store_true", help="actually send both transactions (default is dry-run)")
    args = parser.parse_args()

    settings = public_settings()
    base_address = settings.get("HIE_BASE_PUBLIC_ADDRESS", "")
    stellar_address = settings.get(SOURCE, "")
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", base_address):
        sys.exit("Expected a public Base address in HIE_BASE_PUBLIC_ADDRESS.")
    if not re.fullmatch(r"G[A-Z2-7]{55}", stellar_address):
        sys.exit("Expected a public Stellar G address in HIE_STELLAR_SOURCE_ACCOUNT.")

    amount = Decimal(args.amount_usdc)
    units = int(amount * 10**6)
    usdc, eth = base_balance(base_address)
    print(f"Base balance: {usdc} USDC and {eth} ETH")
    if usdc < amount:
        sys.exit("Insufficient USDC for the configured amount.")
    if eth == 0:
        sys.exit("No ETH for gas -- run base_gas_swap.py first.")

    forwarder_bytes32 = strkey_decode(FORWARDER)
    hook_data = build_hook_data(stellar_address)
    max_fee = fast_transfer_fee_units(units)
    if max_fee >= units:
        sys.exit("Fast Transfer fee would consume the whole amount -- use a larger amount or Standard transfer.")

    print(f"Forwarder (mint_recipient = destinationCaller): {FORWARDER} -> {forwarder_bytes32}")
    print(f"Real recipient (carried in hookData): {stellar_address}")
    print(f"hookData ({len(hook_data)//2 - 1} bytes): {hook_data}")
    print(f"maxFee: {max_fee} units ({Decimal(max_fee)/10**6} USDC) for Fast Transfer")

    approve_args = [BASE_USDC, "approve(address,uint256)", TOKEN_MESSENGER_V2, str(units)]
    burn_args = [
        TOKEN_MESSENGER_V2,
        "depositForBurnWithHook(uint256,uint32,bytes32,address,bytes32,uint256,uint32,bytes)",
        str(units), str(STELLAR_DOMAIN), forwarder_bytes32, BASE_USDC,
        forwarder_bytes32, str(max_fee), str(FAST_FINALITY_THRESHOLD), hook_data,
    ]

    print("\n1) approve:", " ".join(approve_args))
    print("2) depositForBurnWithHook:", " ".join(burn_args))

    if not args.execute:
        print("\nDry-run only. Re-run with --execute to actually sign and send both transactions.")
        return

    print("\nSending approve (will prompt for your keystore password)...")
    subprocess.run(["cast", "send", *approve_args, "--account", args.account, "--rpc-url", RPC_URL], check=True)

    print("\nSending depositForBurnWithHook (will prompt for your keystore password again)...")
    subprocess.run(["cast", "send", *burn_args, "--account", args.account, "--rpc-url", RPC_URL], check=True)

    print("\nBurn submitted. Fast Transfer attestation typically lands in ~8-20 seconds. "
          "Once attested, call CctpForwarder.mint_and_forward(message, attestation) on Stellar "
          "-- NOT MessageTransmitter.receive_message directly -- to complete delivery safely.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, URLError, HTTPError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"CCTP fast burn failed: {error}")
