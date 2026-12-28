"""Read-only Base to Stellar CCTP Fast Transfer check. Signing is disabled."""

import argparse
import base64
import binascii
import re
import sys
from decimal import Decimal, ROUND_CEILING

from stellar_setup import HORIZON, SOURCE, STELLAR_USDC, base_balance, public_settings, read_json

# https://developers.circle.com/cctp/references/stellar-contracts
FORWARDER = "CBZL2IH7F6BIDAA3WBNXYKIXSATJGMSW7K5P5MJ6STX5RXN47TZJDF5T"
FEES = "https://iris-api.circle.com/v2/burn/USDC/fees/6/27"


def validate_address(address, version):
    if not re.fullmatch(r"[A-Z2-7]{56}", address):
        raise ValueError("Invalid Stellar address format.")
    raw = base64.b32decode(address)
    if raw[0] != version or binascii.crc_hqx(raw[:-2], 0) != int.from_bytes(raw[-2:], "little"):
        raise ValueError("Wrong Stellar address type or checksum.")
    return raw[1:33]


def check_stellar_route(wallet, mint_recipient, destination_caller, hook):
    """Reject direct wallet mints and any unexpected forwarding instructions."""
    forwarder = validate_address(FORWARDER, 2 << 3)
    wallet_id = validate_address(wallet, 6 << 3)
    if wallet_id == forwarder or mint_recipient != forwarder or destination_caller != forwarder:
        raise ValueError("Both CCTP address fields must identify Circle's Stellar forwarder.")
    if len(hook) < 32 or hook[:28] != bytes(28):
        raise ValueError("Invalid Circle hook header.")
    recipient = hook[32:]
    if int.from_bytes(hook[28:32], "big") != len(recipient) or recipient != wallet.encode("ascii"):
        raise ValueError("Forwarded address must match the complete configured Stellar address.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--amount-usdc", default="1")
    parser.add_argument("--recipient", help="Cross-check the intended public Stellar address against .env")
    parser.add_argument("--execute", action="store_true", help="Blocked for the unsafe legacy route")
    parser.add_argument("--account", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.execute:
        sys.exit("Blocked before approval. Direct CCTP burns to Stellar G addresses lock funds permanently.")

    settings = public_settings()
    source = settings.get("HIE_BASE_PUBLIC_ADDRESS", "")
    wallet = settings.get(SOURCE, "")
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", source):
        sys.exit("Invalid HIE_BASE_PUBLIC_ADDRESS.")
    if args.recipient is not None and args.recipient != wallet:
        sys.exit("Recipient differs from HIE_STELLAR_SOURCE_ACCOUNT.")
    forwarder = validate_address(FORWARDER, 2 << 3)
    validate_address(wallet, 6 << 3)
    recipient = wallet.encode("ascii")
    hook = bytes(28) + len(recipient).to_bytes(4, "big") + recipient
    check_stellar_route(wallet, forwarder, forwarder, hook)
    if not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,6})?", args.amount_usdc):
        sys.exit("Expected a USDC amount with up to six decimal places.")
    amount = Decimal(args.amount_usdc)
    if amount <= 0:
        sys.exit("Amount must be positive.")

    account = read_json(f"{HORIZON}/accounts/{wallet}")
    if account["account_id"] != wallet:
        sys.exit("Stellar account mismatch.")
    line = next((b for b in account["balances"] if b.get("asset_code") == "USDC"
                 and b.get("asset_issuer") == STELLAR_USDC and b.get("is_authorized")), None)
    if not line or Decimal(line["limit"]) - Decimal(line["balance"]) - Decimal(line["buying_liabilities"]) < amount:
        sys.exit("Missing authorized Stellar USDC trustline or insufficient capacity.")
    usdc, eth = base_balance(source)
    print(f"Base {source}: {usdc} USDC, {eth} ETH")
    if usdc < amount:
        sys.exit("Insufficient Base USDC.")
    rates = [Decimal(str(row["minimumFee"])) for row in read_json(FEES)
             if row["finalityThreshold"] == 1000]
    if len(rates) != 1 or not rates[0].is_finite() or rates[0] < 0:
        sys.exit("No valid Circle Fast Transfer fee available.")
    fee = (amount * rates[0] / 10000).quantize(Decimal("0.000001"), rounding=ROUND_CEILING)
    if fee >= amount:
        sys.exit("Fee would consume transfer.")
    print(f"Stellar forwardRecipient (authorized USDC trustline): {wallet}")
    print(f"Forwarder route checked: {FORWARDER}, {len(hook)}-byte hook")
    print(f"Fast Transfer: {amount} USDC, minimum fee {fee} USDC, estimated {amount-fee} USDC before relay costs.")
    print("Read-only check. No approval, burn or mint submitted.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError) as error:
        sys.exit(f"CCTP check failed: {error}")
