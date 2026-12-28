"""Read-only Base USDC to native ETH estimates. No approvals or orders."""

import re
import sys
from decimal import Decimal
from urllib.error import HTTPError

from stellar_setup import BASE_USDC, base_balance, public_settings, read_json

NATIVE_ETH = "0x" + "e" * 40
COW_RELAYER = "0xc92e8bdf79f0507f65a392b0ab4667716bfe0110"


def allowance(address):
    # USDC allowance(owner, spender) for CoW's production Vault Relayer.
    data = "0xdd62ed3e" + address[2:].zfill(64) + COW_RELAYER[2:].zfill(64)
    reply = read_json("https://base-rpc.publicnode.com", {
        "jsonrpc": "2.0", "id": 1, "method": "eth_call",
        "params": [{"to": BASE_USDC, "data": data}, "latest"],
    })
    return int(reply["result"], 16)


def estimate(address, units):
    response = read_json("https://api.cow.fi/base/api/v1/quote", {
        "from": address,
        "receiver": address,
        "sellToken": BASE_USDC,
        "buyToken": NATIVE_ETH,
        "sellAmountBeforeFee": str(units),
        "kind": "sell",
        "priceQuality": "optimal",
    })
    quote = response["quote"]
    fee = int(quote["feeAmount"])
    output = int(quote["buyAmount"])
    if (quote["buyToken"].lower() != NATIVE_ETH
            or quote["sellToken"].lower() != BASE_USDC
            or int(quote["sellAmount"]) + fee != units
            or not 0 <= fee < units or output <= 0):
        raise ValueError("Unexpected quote")
    print(f'{Decimal(units) / 10**6} USDC including {Decimal(fee) / 10**6} USDC fee'
          f' -> {Decimal(output) / 10**18:f} native ETH')


def main():
    settings = public_settings()
    address = settings.get("HIE_BASE_PUBLIC_ADDRESS", "")
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        sys.exit("Expected a public Base address in HIE_BASE_PUBLIC_ADDRESS.")
    value = settings.get("HIE_BASE_GAS_USDC", "0.10")
    if not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,6})?", value) or Decimal(value) <= 0:
        sys.exit("HIE_BASE_GAS_USDC must be positive with up to six decimal places.")
    amount = Decimal(value)
    units = int(amount * 10**6)
    usdc, eth = base_balance(address)
    print(f"Base balance: {usdc} USDC and {eth} ETH")
    if usdc < amount:
        sys.exit("Insufficient USDC for the configured amount.")
    if allowance(address) >= units:
        print("Existing CoW allowance covers the amount.")
    elif eth == 0:
        print("Insufficient allowance and zero ETH. Gasless approval required.")
    else:
        print("Insufficient CoW allowance. Approval required.")
    estimate(address, units)


if __name__ == "__main__":
    try:
        main()
    except HTTPError as error:
        sys.exit(f"Base check failed: HTTP {error.code}")
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Base check failed: {type(error).__name__}")
