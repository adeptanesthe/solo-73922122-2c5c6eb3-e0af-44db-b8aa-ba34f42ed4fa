#!/usr/bin/env python3
"""End-to-end scenario driver used for the documented live trial.

It talks to the service layer directly (no HTTP), so it runs in the bare
sandbox too.  Two scenarios are exercised against a throwaway database:

  A. rotation and back-signing interleaved
  B. same-nonce proposal competition

Run:  python3 -I scripts/demo_scenarios.py [database path]
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import service  # noqa: E402
from app.database import connect, init_db  # noqa: E402
from app.keys import BUILTIN_KEYS, INITIAL_SIGNER_PUBKEYS, KEY_DIRECTORY  # noqa: E402


def line(title: str) -> None:
    print("\n" + "=" * 68)
    print(title)
    print("=" * 68)


def show_state(conn, note: str) -> None:
    s = service.get_state(conn)
    roster = [r["label"] for r in service.active_signers(conn)]
    print(f"[{note}] nonce={s['nonce']} balance={s['balance']} "
          f"threshold={s['threshold']} roster={roster}")


def scenario_rotation_and_backsigning(conn) -> None:
    line("场景 A：换人 与 补签 交错")
    service.bootstrap(conn, INITIAL_SIGNER_PUBKEYS)
    k3, k4, k5 = KEY_DIRECTORY["key3"], KEY_DIRECTORY["key4"], \
        KEY_DIRECTORY["key5"]
    show_state(conn, "初始")

    # 1) A future-nonce payment is opened and partly signed before rotation.
    pay = service.create_payment(conn, nonce=1, payee=k5, amount=88_000)
    service.sign_proposal(conn, pay, "key1")
    print(f"付款提案 #{pay} (nonce 1) 预先由 key1 签名 -> "
          f"{service.proposal_view(conn, pay)['valid_count']}/2")

    # 2) Rotation at nonce 0, fully signed and executed.
    rot = service.create_rotation(conn, 0, old_pubkey=k3, new_pubkey=k4)
    service.sign_proposal(conn, rot, "key1")
    service.sign_proposal(conn, rot, "key2")
    result = service.execute_proposal(conn, rot)
    print(f"换人提案 #{rot} 执行：nonce {result.nonce} -> "
          f"key3 离任，key4 上任；同号备选 {result.invalidated}")
    show_state(conn, "换人生效")

    # 3) Retained key1 signature still counts; departed key3's does not.
    view = service.proposal_view(conn, pay)
    print(f"待付单 #{pay} 换后有效签名={view['valid_signer_pubkeys']} "
          f"(key1 留任，继续有效)")
    service.attach_external_signature(
        conn, pay, k3,
        BUILTIN_KEYS["key3"].sign(
            service.canonical_message(view)).hex())
    view = service.proposal_view(conn, pay)
    print(f"离任 key3 补签后有效数仍为 {view['valid_count']}（不计入）")

    # 4) New signer key4 back-signs and the payment becomes executable.
    service.sign_proposal(conn, pay, "key4")
    view = service.proposal_view(conn, pay)
    print(f"新任 key4 补签后 valid={view['valid_count']}/2 "
          f"executable={view['executable']}")
    service.execute_proposal(conn, pay)
    show_state(conn, "付款执行后")
    ready = service.finance_pending_payments(conn, only_ready=True)
    print(f"财务视图（当前名单下已签齐待付单）: {[p['id'] for p in ready]}")


def scenario_same_nonce_competition(conn) -> None:
    line("场景 B：同号提案竞争")
    service.reset(conn)
    service.bootstrap(conn, INITIAL_SIGNER_PUBKEYS)
    show_state(conn, "重置后")

    a = service.create_payment(
        conn, 0, payee=KEY_DIRECTORY["key5"], amount=100)
    b = service.create_payment(
        conn, 0, payee=KEY_DIRECTORY["key6"], amount=200)
    for pid in (a, b):
        service.sign_proposal(conn, pid, "key1")
        service.sign_proposal(conn, pid, "key2")
    print(f"同号 nonce=0 的两个付款提案 #{a}、#{b} 均已签齐 2/2")

    result = service.execute_proposal(conn, a)
    print(f"执行 #{a}：nonce={result.nonce}，"
          f"同号被作废提案={result.invalidated}")
    print(f"#{b} 当前状态={service.proposal_view(conn, b)['status']}")
    try:
        service.execute_proposal(conn, b)
    except service.ServiceError as exc:
        print(f"再执行 #{b} 被拒绝：{exc}")
    show_state(conn, "竞争结束")


def main() -> int:
    db_file = sys.argv[1] if len(sys.argv) > 1 else "/tmp/demo_multisig.db"
    if os.path.exists(db_file):
        os.unlink(db_file)
    conn = connect(db_file)
    init_db(conn)
    try:
        scenario_rotation_and_backsigning(conn)
        scenario_same_nonce_competition(conn)
    finally:
        conn.close()
    line("全部场景完成")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
