"""Multisig treasury service - all business rules, framework agnostic.

Rules implemented here (see README for the full list):

* A proposal is either a *payment* (payee + positive integer amount) or a
  *rotation* (replace one signer public key with another).
* Proposals may be created for the current nonce or any future nonce.
* Signatures are Ed25519 over the canonical proposal message and bind the
  whole proposal; a signature is only counted when it verifies against a
  public key that is **currently** in office.
* One public key counts at most once.  Signatures of signers who stay in
  office keep counting after a rotation.
* A fixed threshold of distinct, valid, in-office signatures is required;
  payments and rotations alike must reach it.
* Execution happens strictly in nonce order.  On success the nonce advances
  by one and every other proposal sharing that nonce is invalidated.
* Any failure (bad input, bad signature, insufficient balance, not signed
  enough, stale nonce, ...) leaves balance, roster and nonce untouched.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from . import ed25519
from .keys import (
    BUILTIN_KEYS,
    KEY_DIRECTORY,
    LABEL_BY_PUBKEY,
    key_for_pubkey,
)

DEFAULT_THRESHOLD = 2
DEFAULT_BALANCE = 1_000_000


class ServiceError(Exception):
    """Expected, user-facing validation / business rule failure."""


# --------------------------------------------------------------------------- #
# Bootstrap
# --------------------------------------------------------------------------- #

def bootstrap(conn: sqlite3.Connection,
              initial_pubkeys: list[str],
              threshold: int = DEFAULT_THRESHOLD,
              balance: int = DEFAULT_BALANCE) -> None:
    """Initialise state + roster.  No-op if state already exists."""
    row = conn.execute("SELECT 1 FROM state WHERE id = 1").fetchone()
    if row:
        return
    if not (1 <= threshold <= len(initial_pubkeys)):
        raise ServiceError("threshold must be between 1 and the signer count")
    with conn:  # single implicit transaction
        conn.execute(
            "INSERT INTO state(id, balance, nonce, threshold) VALUES (1, ?, 0, ?)",
            (balance, threshold),
        )
        for pk in initial_pubkeys:
            label = LABEL_BY_PUBKEY.get(pk, "external")
            conn.execute(
                "INSERT INTO signers(pubkey, label) VALUES (?, ?)",
                (pk, label),
            )


def reset(conn: sqlite3.Connection) -> None:
    """Wipe every table (drill-only reset button)."""
    tables = ["roster_events", "ledger", "signatures", "proposals",
              "signers", "state"]
    with conn:
        for table in tables:
            conn.execute(f"DELETE FROM {table}")


# --------------------------------------------------------------------------- #
# Reads
# --------------------------------------------------------------------------- #

def get_state(conn: sqlite3.Connection) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM state WHERE id = 1").fetchone()
    if not row:
        raise ServiceError("treasury is not initialised")
    return row


def active_signers(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM signers WHERE removed_at IS NULL ORDER BY id"
    ).fetchall()


def active_pubkeys(conn: sqlite3.Connection) -> set[str]:
    return {row["pubkey"] for row in active_signers(conn)}


def _row_to_proposal(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["label"] = LABEL_BY_PUBKEY.get(d.get("payee") or "", "")
    return d


def list_proposals(conn: sqlite3.Connection,
                   status: str | None = None,
                   kind: str | None = None) -> list[dict]:
    sql = "SELECT * FROM proposals WHERE 1=1"
    params: list = []
    if status:
        sql += " AND status = ?"
        params.append(status)
    if kind:
        sql += " AND kind = ?"
        params.append(kind)
    sql += " ORDER BY nonce, id"
    return [_row_to_proposal(r) for r in conn.execute(sql, params).fetchall()]


def get_proposal(conn: sqlite3.Connection, proposal_id: int) -> dict:
    row = conn.execute(
        "SELECT * FROM proposals WHERE id = ?", (proposal_id,)
    ).fetchone()
    if not row:
        raise ServiceError(f"proposal {proposal_id} not found")
    return _row_to_proposal(row)


def list_signatures(conn: sqlite3.Connection, proposal_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM signatures WHERE proposal_id = ? ORDER BY id",
        (proposal_id,),
    ).fetchall()
    out = []
    for row in rows:
        d = dict(row)
        d["signer_label"] = LABEL_BY_PUBKEY.get(d["pubkey"], "external")
        out.append(d)
    return out


def list_ledger(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM ledger ORDER BY id DESC"
    ).fetchall()


def list_roster_events(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM roster_events ORDER BY id DESC"
    ).fetchall()


# --------------------------------------------------------------------------- #
# Canonical message + signature counting
# --------------------------------------------------------------------------- #

def canonical_message(proposal: dict) -> bytes:
    """Deterministic byte string the signatures are computed over.

    Every field of the proposal is included, so a signature cannot be replayed
    onto a different proposal (different payee, amount, nonce or rotation).
    """
    nonce = int(proposal["nonce"])
    if proposal["kind"] == "payment":
        payload = (
            f"MSW-PAY|nonce={nonce}|payee={proposal['payee']}"
            f"|amount={int(proposal['amount'])}"
        )
    elif proposal["kind"] == "rotation":
        payload = (
            f"MSW-ROT|nonce={nonce}|old={proposal['old_pubkey']}"
            f"|new={proposal['new_pubkey']}"
        )
    else:  # pragma: no cover - constrained by the schema
        raise ServiceError("unknown proposal kind")
    return payload.encode("utf-8")


def _valid_in_office_signers(conn: sqlite3.Connection,
                             proposal: dict) -> list[str]:
    """Distinct pubkeys whose stored signature verifies AND is in office now.

    Re-verification on every read means a rotation immediately changes the
    effective weight set: removed signers stop counting, retained signers'
    existing signatures keep counting without any re-signing.
    """
    message = canonical_message(proposal)
    in_office = active_pubkeys(conn)
    counted: list[str] = []
    seen: set[str] = set()
    for sig in list_signatures(conn, proposal["id"]):
        pk_hex = sig["pubkey"]
        if pk_hex in seen:
            continue  # one public key counts at most once (also UNIQUE in DB)
        seen.add(pk_hex)
        if pk_hex not in in_office:
            continue
        try:
            pk = bytes.fromhex(pk_hex)
            raw_sig = bytes.fromhex(sig["signature"])
        except ValueError:
            continue
        if ed25519.verify(pk, message, raw_sig):
            counted.append(pk_hex)
    return counted


def proposal_view(conn: sqlite3.Connection, proposal_id: int) -> dict:
    """Full proposal detail including signature bookkeeping against the
    *current* roster."""
    proposal = get_proposal(conn, proposal_id)
    state = get_state(conn)
    valid_pubkeys = _valid_in_office_signers(conn, proposal)
    all_sigs = list_signatures(conn, proposal_id)
    stale = (proposal["status"] == "open"
             and proposal["nonce"] < state["nonce"])
    ready = (
        proposal["status"] == "open"
        and not stale
        and len(valid_pubkeys) >= state["threshold"]
    )
    executable = ready and proposal["nonce"] == state["nonce"]
    proposal.update(
        signatures=all_sigs,
        valid_signer_pubkeys=valid_pubkeys,
        valid_count=len(valid_pubkeys),
        threshold=state["threshold"],
        stale=stale,
        ready=ready,
        executable=executable,
    )
    return proposal


# --------------------------------------------------------------------------- #
# Proposal creation
# --------------------------------------------------------------------------- #

def _validate_pubkey_hex(value: str, field: str) -> str:
    pk = value.strip().lower()
    try:
        raw = bytes.fromhex(pk)
    except ValueError:
        raise ServiceError(f"{field} must be 32 bytes hex (64 chars)")
    if len(raw) != 32:
        raise ServiceError(f"{field} must be 32 bytes hex (64 chars)")
    return pk


def create_payment(conn: sqlite3.Connection, nonce: int,
                   payee: str, amount: int) -> int:
    state = get_state(conn)
    if not isinstance(nonce, int) or nonce < state["nonce"]:
        raise ServiceError(
            f"nonce must be an integer >= current nonce {state['nonce']}"
        )
    payee = (payee or "").strip().lower()
    if not payee:
        raise ServiceError("payee address is required")
    try:
        bytes.fromhex(payee)
    except ValueError:
        raise ServiceError("payee must be a hex address")
    if len(payee) != 64:
        raise ServiceError("payee must be 32 bytes hex (64 hex chars)")
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise ServiceError("amount must be a positive integer")
    if amount <= 0:
        raise ServiceError("amount must be a positive integer")
    with conn:
        cur = conn.execute(
            "INSERT INTO proposals(nonce, kind, payee, amount) "
            "VALUES (?, 'payment', ?, ?)",
            (nonce, payee, amount),
        )
        return cur.lastrowid


def create_rotation(conn: sqlite3.Connection, nonce: int,
                    old_pubkey: str, new_pubkey: str) -> int:
    state = get_state(conn)
    if not isinstance(nonce, int) or nonce < state["nonce"]:
        raise ServiceError(
            f"nonce must be an integer >= current nonce {state['nonce']}"
        )
    old_pk = _validate_pubkey_hex(old_pubkey, "old_pubkey")
    new_pk = _validate_pubkey_hex(new_pubkey, "new_pubkey")
    if old_pk == new_pk:
        raise ServiceError("new signer must differ from the removed signer")
    in_office = active_pubkeys(conn)
    if old_pk not in in_office:
        raise ServiceError("old_pubkey is not a current signer")
    if new_pk in in_office:
        raise ServiceError("new_pubkey is already a current signer")
    if new_pk not in KEY_DIRECTORY.values():
        raise ServiceError(
            "new_pubkey must be one of the built-in spare drill keys"
        )
    with conn:
        cur = conn.execute(
            "INSERT INTO proposals(nonce, kind, old_pubkey, new_pubkey) "
            "VALUES (?, 'rotation', ?, ?)",
            (nonce, old_pk, new_pk),
        )
        return cur.lastrowid


# --------------------------------------------------------------------------- #
# Signing
# --------------------------------------------------------------------------- #

def sign_proposal(conn: sqlite3.Connection, proposal_id: int,
                  signer_label_or_pubkey: str) -> dict:
    """Sign with a built-in drill key.

    The built-in keys may sign any proposal (current or future nonce).  The
    signature is stored as long as it cryptographically verifies against the
    proposal; whether it *counts* is decided at verification time against the
    roster in office then.
    """
    proposal = get_proposal(conn, proposal_id)
    if proposal["status"] != "open":
        raise ServiceError(
            f"proposal {proposal_id} is {proposal['status']}, "
            "it can no longer be signed"
        )
    key = BUILTIN_KEYS.get(signer_label_or_pubkey) \
        or key_for_pubkey(signer_label_or_pubkey)
    if key is None:
        raise ServiceError(
            f"unknown drill key '{signer_label_or_pubkey}'; "
            f"available: {', '.join(sorted(BUILTIN_KEYS))}"
        )

    message = canonical_message(proposal)
    signature = key.sign(message)
    # Self-check before persisting: a stored row must always verify.
    if not ed25519.verify(key.public_key, message, signature):
        raise ServiceError("internal error: freshly made signature failed "
                           "verification")

    try:
        with conn:
            conn.execute(
                "INSERT INTO signatures(proposal_id, pubkey, signature) "
                "VALUES (?, ?, ?)",
                (proposal_id, key.public_key_hex, signature.hex()),
            )
    except sqlite3.IntegrityError:
        raise ServiceError(
            f"{key.label} has already signed proposal {proposal_id}"
        )
    return proposal_view(conn, proposal_id)


def attach_external_signature(conn: sqlite3.Connection, proposal_id: int,
                              pubkey_hex: str, signature_hex: str) -> dict:
    """Store an externally produced signature only when it verifies.

    This proves the verification path end-to-end: invalid signatures are
    rejected and never influence the count.
    """
    proposal = get_proposal(conn, proposal_id)
    if proposal["status"] != "open":
        raise ServiceError(
            f"proposal {proposal_id} is {proposal['status']}"
        )
    pk_hex = _validate_pubkey_hex(pubkey_hex, "pubkey")
    try:
        raw_sig = bytes.fromhex(signature_hex.strip())
    except ValueError:
        raise ServiceError("signature must be hex")
    if len(raw_sig) != 64:
        raise ServiceError("signature must be 64 bytes (128 hex chars)")
    message = canonical_message(proposal)
    if not ed25519.verify(bytes.fromhex(pk_hex), message, raw_sig):
        raise ServiceError("signature verification failed")
    try:
        with conn:
            conn.execute(
                "INSERT INTO signatures(proposal_id, pubkey, signature) "
                "VALUES (?, ?, ?)",
                (proposal_id, pk_hex, raw_sig.hex()),
            )
    except sqlite3.IntegrityError:
        raise ServiceError("that public key has already signed this proposal")
    return proposal_view(conn, proposal_id)


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #

@dataclass
class ExecutionResult:
    proposal_id: int
    nonce: int
    kind: str
    balance_after: int
    invalidated: list[int]


def execute_proposal(conn: sqlite3.Connection, proposal_id: int) -> ExecutionResult:
    """Execute one proposal if fully signed and due for the current nonce.

    Atomic: every check and every mutation happens in one SQLite transaction.
    Any failure rolls back, so balance, roster and nonce stay untouched.
    """
    with conn:  # BEGIN ... COMMIT / rollback on exception
        state = get_state(conn)
        proposal = get_proposal(conn, proposal_id)

        if proposal["status"] != "open":
            raise ServiceError(
                f"proposal {proposal_id} is {proposal['status']}"
            )
        if proposal["nonce"] != state["nonce"]:
            raise ServiceError(
                f"proposal nonce {proposal['nonce']} != current nonce "
                f"{state['nonce']}; proposals execute strictly in order"
            )
        valid = _valid_in_office_signers(conn, proposal)
        if len(valid) < state["threshold"]:
            raise ServiceError(
                f"only {len(valid)} valid in-office signature(s); "
                f"threshold is {state['threshold']}"
            )

        new_balance = state["balance"]
        if proposal["kind"] == "payment":
            amount = int(proposal["amount"])
            if amount > state["balance"]:
                raise ServiceError(
                    f"insufficient balance: {amount} > {state['balance']}"
                )
            new_balance = state["balance"] - amount

        # Mutations -------------------------------------------------------- #
        next_nonce = state["nonce"] + 1
        if proposal["kind"] == "payment":
            conn.execute(
                "UPDATE state SET balance = ?, nonce = ?, "
                "updated_at = datetime('now') WHERE id = 1",
                (new_balance, next_nonce),
            )
            conn.execute(
                "INSERT INTO ledger(nonce, proposal_id, kind, payee, amount, "
                "balance_after, note) VALUES (?, ?, 'payment', ?, ?, ?, ?)",
                (state["nonce"], proposal_id, proposal["payee"], amount,
                 new_balance, "multisig payment executed"),
            )
        else:
            conn.execute(
                "UPDATE state SET nonce = ?, "
                "updated_at = datetime('now') WHERE id = 1",
                (next_nonce,),
            )
            conn.execute(
                "UPDATE signers SET removed_at = datetime('now') "
                "WHERE pubkey = ? AND removed_at IS NULL",
                (proposal["old_pubkey"],),
            )
            conn.execute(
                "INSERT INTO signers(pubkey, label) VALUES (?, ?)",
                (proposal["new_pubkey"],
                 LABEL_BY_PUBKEY.get(proposal["new_pubkey"], "external")),
            )
            conn.execute(
                "INSERT INTO roster_events(nonce, proposal_id, old_pubkey, "
                "new_pubkey) VALUES (?, ?, ?, ?)",
                (state["nonce"], proposal_id,
                 proposal["old_pubkey"], proposal["new_pubkey"]),
            )
            conn.execute(
                "INSERT INTO ledger(nonce, proposal_id, kind, balance_after, "
                "note) VALUES (?, ?, 'rotation', ?, ?)",
                (state["nonce"], proposal_id, state["balance"],
                 "signer rotation executed"),
            )

        conn.execute(
            "UPDATE proposals SET status = 'executed', "
            "executed_at = datetime('now') WHERE id = ?",
            (proposal_id,),
        )
        # Same-nonce competitors become unusable alternatives.
        invalidated = [
            row["id"] for row in conn.execute(
                "SELECT id FROM proposals WHERE nonce = ? AND status = 'open' "
                "AND id != ? ORDER BY id",
                (state["nonce"], proposal_id),
            ).fetchall()
        ]
        if invalidated:
            conn.executemany(
                "UPDATE proposals SET status = 'invalidated', "
                "reject_reason = 'same-nonce alternative was executed' "
                "WHERE id = ?",
                [(pid,) for pid in invalidated],
            )

        return ExecutionResult(
            proposal_id=proposal_id,
            nonce=state["nonce"],
            kind=proposal["kind"],
            balance_after=new_balance,
            invalidated=invalidated,
        )


# --------------------------------------------------------------------------- #
# Finance view: pending payments that are fully signed under the current roster
# --------------------------------------------------------------------------- #

def finance_pending_payments(conn: sqlite3.Connection,
                             only_ready: bool = False) -> list[dict]:
    state = get_state(conn)
    rows = conn.execute(
        "SELECT * FROM proposals WHERE kind = 'payment' AND status = 'open' "
        "ORDER BY nonce, id"
    ).fetchall()
    views = []
    for row in rows:
        view = proposal_view(conn, row["id"])
        view["current_nonce"] = state["nonce"]
        views.append(view)
    if only_ready:
        views = [v for v in views if v["ready"]]
    return views
