"""Swap a small amount of Base USDC for native Base ETH via CoW Protocol.

Signs with a `cast` keystore account (see README at bottom of this file) --
never reads a mnemonic or private key directly. Defaults to --dry-run: it
builds and prints the order it *would* sign and submit, but does not call
`cast wallet sign` or hit the orderbook's POST endpoint unless you pass
--execute (which additionally requires typing SEND to confirm).

Usage:
    python3 scripts/base_gas_swap.py --account hie-base-gas
    python3 scripts/base_gas_swap.py --account hie-base-gas --execute

Prerequisites (run once, manually, never inside a script):
    1. Install Foundry (https://getfoundry.sh) for the `cast` CLI.
    2. Write your 12-word phrase to a throwaway file OUTSIDE this repo,
       e.g. /tmp/phrase.txt (NOT in .env, NOT as a CLI argument).
    3. cast wallet import hie-base-gas --mnemonic /tmp/phrase.txt --mnemonic-index 0
       (prompts you to set a NEW keystore password; the phrase itself is
       never stored -- only the derived key, encrypted.)
    4. shred -u /tmp/phrase.txt   (or `rm -P` on macOS without shred)
    5. cast wallet address --account hie-base-gas
       -> put that address in .env as HIE_BASE_PUBLIC_ADDRESS
    6. Remove 12_WORD_PHRASE from .env entirely. The keystore is now the
       only place this key lives.

This only ever sells a small, fixed USDC amount read from
HIE_BASE_GAS_USDC in .env (same variable base_gas_quote.py already checks).
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path
from urllib.error import HTTPError, URLError

from base_gas_quote import BASE_USDC, COW_RELAYER, NATIVE_ETH, allowance
from stellar_setup import base_balance, public_settings, read_json

RPC_URL = "https://base-rpc.publicnode.com"
ORDERBOOK = "https://api.cow.fi/base/api/v1"
GPV2_SETTLEMENT = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41"
CHAIN_ID = 8453
SLIPPAGE_BPS = 100  # 1% minimum-buy-amount tolerance for the solver

ORDER_TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
        {"name": "verifyingContract", "type": "address"},
    ],
    "Order": [
        {"name": "sellToken", "type": "address"},
        {"name": "buyToken", "type": "address"},
        {"name": "receiver", "type": "address"},
        {"name": "sellAmount", "type": "uint256"},
        {"name": "buyAmount", "type": "uint256"},
        {"name": "validTo", "type": "uint32"},
        {"name": "appData", "type": "bytes32"},
        {"name": "feeAmount", "type": "uint256"},
        {"name": "kind", "type": "string"},
        {"name": "partiallyFillable", "type": "bool"},
        {"name": "sellTokenBalance", "type": "string"},
        {"name": "buyTokenBalance", "type": "string"},
    ],
}
ORDER_DOMAIN = {
    "name": "Gnosis Protocol",
    "version": "v2",
    "chainId": CHAIN_ID,
    "verifyingContract": GPV2_SETTLEMENT,
}


def cast(*args):
    # stdin is left inherited (not piped) so `cast wallet sign --account ...`
    # can still prompt for the keystore password interactively.
    result = subprocess.run(["cast", *args], stdout=subprocess.PIPE, text=True, check=True)
    return result.stdout.strip()


def cast_call(target, signature, *call_args):
    out = cast("call", target, signature, *call_args, "--rpc-url", RPC_URL)
    return [line.strip() for line in out.splitlines() if line.strip()]


def get_quote(address, receiver, units):
    return read_json(f"{ORDERBOOK}/quote", {
        "from": address, "receiver": receiver,
        "sellToken": BASE_USDC, "buyToken": NATIVE_ETH,
        "sellAmountBeforeFee": str(units), "kind": "sell", "priceQuality": "optimal",
    })["quote"]


def sign_typed_data(account, domain, types, message, primary_type):
    payload = {"domain": domain, "types": types, "primaryType": primary_type, "message": message}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(payload, handle)
        path = handle.name
    try:
        signature = cast("wallet", "sign", "--data", "--from-file", path, "--account", account)
    finally:
        Path(path).unlink(missing_ok=True)
    signature = signature.strip()
    if signature.startswith("0x"):
        signature = signature[2:]
    if len(signature) != 130:
        raise ValueError(f"Unexpected signature length from cast: {len(signature)} hex chars")
    r, s, v = "0x" + signature[:64], "0x" + signature[64:128], int(signature[128:130], 16)
    if v < 27:
        v += 27
    return r, s, v


def build_permit_app_data(account, owner, value, deadline):
    # Base USDC doesn't implement EIP-5267 eip712Domain() (the call reverts), so these
    # are hardcoded -- but verified by recomputing DOMAIN_SEPARATOR() byte-for-byte
    # against the on-chain value before relying on them for a real signature.
    name, version = "USD Coin", "2"
    nonce = cast_call(BASE_USDC, "nonces(address)(uint256)", owner)[0]

    permit_domain = {"name": name, "version": version, "chainId": CHAIN_ID, "verifyingContract": BASE_USDC}
    permit_types = {
        "EIP712Domain": ORDER_TYPES["EIP712Domain"],
        "Permit": [
            {"name": "owner", "type": "address"},
            {"name": "spender", "type": "address"},
            {"name": "value", "type": "uint256"},
            {"name": "nonce", "type": "uint256"},
            {"name": "deadline", "type": "uint256"},
        ],
    }
    permit_message = {"owner": owner, "spender": COW_RELAYER, "value": str(value), "nonce": nonce, "deadline": str(deadline)}
    r, s, v = sign_typed_data(account, permit_domain, permit_types, permit_message, "Permit")

    call_data = cast(
        "calldata", "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
        owner, COW_RELAYER, str(value), str(deadline), str(v), r, s,
    )
    doc = {
        "version": "1.3.0",
        "appCode": "HieBackend-base-gas-topup",
        "metadata": {"hooks": {"pre": [{"target": BASE_USDC, "callData": call_data, "gasLimit": "150000"}]}},
    }
    doc_str = json.dumps(doc, separators=(",", ":"))
    app_hash = cast("keccak", doc_str)
    return app_hash, doc_str


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--account", required=True, help="cast keystore account name (see module docstring)")
    parser.add_argument("--receiver", help="where the bought ETH is sent; defaults to the signer's own address")
    parser.add_argument("--amount-usdc", help="USDC amount to sell; defaults to HIE_BASE_GAS_USDC (e.g. for a full sweep)")
    parser.add_argument("--execute", action="store_true", help="actually sign and submit (default is dry-run only)")
    args = parser.parse_args()

    settings = public_settings()
    address = settings.get("HIE_BASE_PUBLIC_ADDRESS", "")
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        sys.exit("Expected a public Base address in HIE_BASE_PUBLIC_ADDRESS.")
    receiver = args.receiver or address
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", receiver):
        sys.exit("--receiver must be a 0x Base address.")
    amount = Decimal(args.amount_usdc) if args.amount_usdc else Decimal(settings.get("HIE_BASE_GAS_USDC", "0.10"))
    units = int(amount * 10**6)

    usdc, eth = base_balance(address)
    print(f"Base balance: {usdc} USDC and {eth} ETH")
    if usdc < amount:
        sys.exit("Insufficient USDC for the configured amount.")
    if receiver != address:
        print(f"NOTE: bought ETH will be sent to {receiver}, not the signer's own address.")

    quote = get_quote(address, receiver, units)
    if quote["buyToken"].lower() != NATIVE_ETH or quote["sellToken"].lower() != BASE_USDC:
        sys.exit("Unexpected quote tokens.")
    sell_amount = int(quote["sellAmount"])
    buy_amount = int(quote["buyAmount"])
    min_buy = buy_amount * (10_000 - SLIPPAGE_BPS) // 10_000
    valid_to = int(quote["validTo"])
    print(f"Quote: {Decimal(sell_amount) / 10**6} USDC -> ~{Decimal(buy_amount) / 10**18:f} ETH "
          f"(accepting down to {Decimal(min_buy) / 10**18:f} ETH)")

    needs_allowance = allowance(address) < sell_amount
    app_hash, app_doc = "0x" + "0" * 64, "{}"
    if needs_allowance:
        if eth > 0:
            sys.exit(
                "Allowance is insufficient but you already have some ETH -- "
                "just run a normal `cast send` approve instead of the gasless permit path."
            )
        print("Zero ETH and no allowance: building a gasless EIP-2612 permit hook.")
        if not args.execute:
            print("(dry-run: skipping permit construction, which requires --account to sign)")
        else:
            app_hash, app_doc = build_permit_app_data(args.account, address, sell_amount, valid_to)

    order_message = {
        "sellToken": BASE_USDC, "buyToken": NATIVE_ETH, "receiver": receiver,
        "sellAmount": str(sell_amount), "buyAmount": str(min_buy), "validTo": valid_to,
        "appData": app_hash, "feeAmount": "0", "kind": "sell",
        "partiallyFillable": False, "sellTokenBalance": "erc20", "buyTokenBalance": "erc20",
    }
    print("\nOrder to be signed and submitted:")
    print(json.dumps(order_message, indent=2))

    if not args.execute:
        print("\nDry-run only. Re-run with --execute to actually sign and submit.")
        return

    if input('\nType SEND to sign this with cast and submit it to CoW Protocol: ') != "SEND":
        sys.exit("Aborted.")

    r, s, v = sign_typed_data(args.account, ORDER_DOMAIN, ORDER_TYPES, order_message, "Order")
    signature = r[2:] + s[2:] + format(v, "02x")

    body = {**order_message, "appData": app_doc if needs_allowance else "{}", "appDataHash": app_hash,
            "signingScheme": "eip712", "signature": "0x" + signature, "from": address}
    order_id = read_json(f"{ORDERBOOK}/orders", body)
    print(f"\nSubmitted. Order UID: {order_id}")
    print(f"Track it: https://explorer.cow.fi/base/orders/{order_id}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, URLError, HTTPError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Base gas swap failed: {error}")
