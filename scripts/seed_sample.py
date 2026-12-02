"""Seed the drill database with the documented sample scenario.

Runs automatically on first container start (see entrypoint.sh) and can be run
manually: ``python -m scripts.seed_sample``.  It is safe to run repeatedly:
existing rows are left untouched unless --reset is given.

Sample layout (threshold = 2, balance = 1,000,000, nonce starts at 0):
  P1  nonce 0 payment 120,000 -> key4 address, signed by key1 + key2
      => fully signed and executable immediately
  P2  nonce 1 payment 5,000   -> key5 address, signed by key2 only
      => future-nonce proposal waiting for one more signature
"""

from __future__ import annotations

import argparse
import sys

from app import service
from app.database import connect, init_db
from app.keys import (
    BUILTIN_KEYS,
    INITIAL_SIGNER_PUBKEYS,
    KEY_DIRECTORY,
)


def seed(db_file: str | None = None, reset: bool = False) -> dict:
    conn = connect(db_file)
    init_db(conn)
    if reset:
        service.reset(conn)
    service.bootstrap(conn, INITIAL_SIGNER_PUBKEYS)

    # Skip everything if sample proposals already exist.
    existing = conn.execute(
        "SELECT COUNT(*) AS n FROM proposals"
    ).fetchone()["n"]
    if existing:
        conn.close()
        return {"skipped": True}

    p1 = service.create_payment(
        conn, nonce=0,
        payee=KEY_DIRECTORY["key4"], amount=120_000,
    )
    service.sign_proposal(conn, p1, "key1")
    service.sign_proposal(conn, p1, "key2")

    p2 = service.create_payment(
        conn, nonce=1,
        payee=KEY_DIRECTORY["key5"], amount=5_000,
    )
    service.sign_proposal(conn, p2, "key2")

    conn.close()
    return {"skipped": False, "proposal_1": p1, "proposal_2": p2}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="seed multisig drill data")
    parser.add_argument("--reset", action="store_true",
                        help="wipe existing data before seeding")
    args = parser.parse_args(argv)
    result = seed(reset=args.reset)
    if result["skipped"]:
        print("database already contains proposals; nothing to do "
              "(use --reset to wipe and reseed)")
    else:
        print(f"seeded sample proposals P1=#{result['proposal_1']} "
              f"(signed 2/2, executable), "
              f"P2=#{result['proposal_2']} (signed 1/2, future nonce)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
