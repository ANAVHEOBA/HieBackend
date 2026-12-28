"""Check Hie's public mainnet balances and optionally create a local fee payer."""

import argparse
import fcntl
import json
import re
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ENV = Path(__file__).resolve().parents[1] / ".env"
SOURCE = "HIE_STELLAR_SOURCE_ACCOUNT"
HORIZON = "https://horizon.stellar.org"
STELLAR_USDC = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
STROOPS = Decimal(10_000_000)


def public_settings():
    keys = {SOURCE, "HIE_BASE_PUBLIC_ADDRESS", "HIE_STELLAR_SETUP_USDC", "HIE_BASE_GAS_USDC"}
    result = {}
    for line in ENV.read_text().splitlines():
        key, _, value = line.partition("=")
        if key in keys:
            if key in result:
                raise ValueError(f"Duplicate {key} in .env")
            result[key] = value.strip().strip("\"'")
    return result


def new_source():
    # Keep only the public address in Hie. The CLI handles all key material.
    with ENV.open("r+") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        contents = file.read()
        empty = re.compile(r"^HIE_STELLAR_SOURCE_ACCOUNT=[ \t]*$", re.MULTILINE)
        if not empty.search(contents) or public_settings().get(SOURCE):
            raise ValueError("A new identity requires a single empty HIE_STELLAR_SOURCE_ACCOUNT.")
        name = "hie-fee-payer"
        subprocess.run(
            ["stellar", "keys", "generate", name, "--secure-store"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        address = subprocess.check_output(
            ["stellar", "keys", "public-key", name], text=True, stderr=subprocess.DEVNULL,
        ).strip()
        if not re.fullmatch(r"G[A-Z2-7]{55}", address):
            raise ValueError("Check the public address of the hie-fee-payer identity in Stellar CLI.")
        file.seek(0)
        file.write(empty.sub(f"{SOURCE}={address}", contents, count=1))
        file.truncate()
        print(f"Created local identity {name}. Its Stellar account needs funding to become active.")
        return address


def read_json(url, body=None):
    request = Request(url, headers={"User-Agent": "HieBackend/0.1"})
    if body is not None:
        request.add_header("Content-Type", "application/json")
        request.data = json.dumps(body).encode()
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def base_balance(address):
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        raise ValueError("Expected a public Base address in HIE_BASE_PUBLIC_ADDRESS.")
    calls = [
        ("eth_chainId", []),
        ("eth_getBalance", [address, "latest"]),
        ("eth_call", [{"to": BASE_USDC, "data": "0x70a08231" + address[2:].zfill(64)}, "latest"]),
    ]
    batch = [
        dict(jsonrpc="2.0", id=index, method=method, params=params)
        for index, (method, params) in enumerate(calls)
    ]
    replies = read_json("https://base-rpc.publicnode.com", batch)
    result = {item["id"]: int(item["result"], 16) for item in replies}
    if result[0] != 8453:
        raise ValueError("Unexpected Base network.")
    return Decimal(result[2]) / 1_000_000, Decimal(result[1]) / 10**18


def stellar_estimate(amount):
    params = urlencode(dict(
        source_asset_type="credit_alphanum4", source_asset_code="USDC",
        source_asset_issuer=STELLAR_USDC, source_amount=format(amount, "f"),
        destination_assets="native",
    ))
    paths = read_json(f"{HORIZON}/paths/strict-send?{params}")["_embedded"]["records"]
    return max((Decimal(path["destination_amount"]) for path in paths), default=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--new", action="store_true", help="Create a fresh, unfunded identity in the OS secure store")
    args = parser.parse_args()
    settings = public_settings()
    amount = Decimal(settings["HIE_STELLAR_SETUP_USDC"])
    if not amount.is_finite() or amount <= 0 or amount.as_tuple().exponent < -6:
        raise ValueError("Set HIE_STELLAR_SETUP_USDC to a positive amount with up to six decimal places.")
    source = new_source() if args.new else settings.get(SOURCE)
    if source and not re.fullmatch(r"G[A-Z2-7]{55}", source):
        raise ValueError("HIE_STELLAR_SOURCE_ACCOUNT requires a public Stellar G address.")
    print(f"Stellar mainnet fee payer: {source or 'unset'}")
    if source:
        try:
            account = read_json(f"{HORIZON}/accounts/{source}")
            balance = next(b["balance"] for b in account["balances"] if b["asset_type"] == "native")
            print(f"Stellar mainnet balance: {balance} XLM")
        except HTTPError as error:
            if error.code != 404:
                raise
            print("Stellar mainnet account is unfunded.")
    usdc, eth = base_balance(settings["HIE_BASE_PUBLIC_ADDRESS"])
    print(f"Base mainnet: {usdc} USDC and {eth} ETH")
    estimate = stellar_estimate(amount)
    if estimate is None:
        print("Stellar has no matching USDC to XLM price available.")
        return
    ledger = read_json(f"{HORIZON}/ledgers?limit=1&order=desc")["_embedded"]["records"][0]
    reserve = 2 * Decimal(ledger["base_reserve_in_stroops"]) / STROOPS
    print(f"On Stellar only: {amount} USDC ≈ {estimate} XLM before fees.")
    print(f"A new basic account reserves {reserve} XLM. Estimated remainder before fees: {max(0, estimate - reserve)} XLM.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, URLError, subprocess.CalledProcessError, ValueError, ArithmeticError, LookupError, TypeError, StopIteration) as error:
        detail = str(error) if type(error) is ValueError else type(error).__name__
        sys.exit(f"Stellar setup check failed: {detail}")
