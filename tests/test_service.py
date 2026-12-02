"""End-to-end business rule tests against an in-memory SQLite database."""

import os
import tempfile
import unittest

from app import service
from app.database import connect, init_db
from app.keys import (
    BUILTIN_KEYS,
    INITIAL_SIGNER_PUBKEYS,
    KEY_DIRECTORY,
)


class DrillTestCase(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.conn = connect(self.path)
        init_db(self.conn)
        service.bootstrap(self.conn, INITIAL_SIGNER_PUBKEYS)
        self.k1, self.k2, self.k3 = (KEY_DIRECTORY[x]
                                     for x in ("key1", "key2", "key3"))
        self.k4, self.k5, self.k6 = (KEY_DIRECTORY[x]
                                     for x in ("key4", "key5", "key6"))

    def tearDown(self):
        self.conn.close()
        os.unlink(self.path)

    # -- helpers ---------------------------------------------------------- #
    def pay(self, nonce=0, amount=100, payee=None):
        return service.create_payment(
            self.conn, nonce=nonce, payee=payee or self.k4, amount=amount)

    def view(self, pid):
        return service.proposal_view(self.conn, pid)

    # -- happy path ------------------------------------------------------- #
    def test_full_payment_flow(self):
        pid = self.pay(amount=120)
        service.sign_proposal(self.conn, pid, "key1")
        v = self.view(pid)
        self.assertEqual(v["valid_count"], 1)
        self.assertFalse(v["executable"])

        service.sign_proposal(self.conn, pid, "key2")
        v = self.view(pid)
        self.assertEqual(v["valid_count"], 2)
        self.assertTrue(v["executable"])

        result = service.execute_proposal(self.conn, pid, )
        self.assertEqual(result.balance_after,
                         service.DEFAULT_BALANCE - 120)
        state = service.get_state(self.conn)
        self.assertEqual(state["nonce"], 1)
        self.assertEqual(state["balance"], service.DEFAULT_BALANCE - 120)
        ledger = service.list_ledger(self.conn)
        self.assertEqual(ledger[0]["kind"], "payment")

    def test_threshold_requires_distinct_pubkeys(self):
        pid = self.pay()
        service.sign_proposal(self.conn, pid, "key1")
        # Same key cannot sign twice.
        with self.assertRaises(service.ServiceError):
            service.sign_proposal(self.conn, pid, "key1")
        self.assertEqual(self.view(pid)["valid_count"], 1)
        # A non-signer's valid signature is stored but never counted.
        service.attach_external_signature(
            self.conn, pid, KEY_DIRECTORY["key9"],
            BUILTIN_KEYS["key9"].sign(
                service.canonical_message(self.view(pid))).hex())
        v = self.view(pid)
        self.assertEqual(len(v["signatures"]), 2)
        self.assertEqual(v["valid_count"], 1)

    def test_externally_supplied_bad_signature_rejected(self):
        pid = self.pay()
        with self.assertRaises(service.ServiceError):
            service.attach_external_signature(
                self.conn, pid, self.k1, "ab" * 64)
        self.assertEqual(self.view(pid)["valid_count"], 0)

    def test_signature_binds_full_proposal(self):
        # A signature made for one proposal must not verify for another.
        p_a = self.pay(amount=100)
        p_b = self.pay(amount=999)
        sig_a = BUILTIN_KEYS["key1"].sign(
            service.canonical_message(self.view(p_a)))
        # Feed p_a's signature bytes as an "external" signature onto p_b.
        with self.assertRaises(service.ServiceError):
            service.attach_external_signature(
                self.conn, p_b, self.k1, sig_a.hex())

    def test_future_nonce_proposals_can_be_signed_but_wait(self):
        future = self.pay(nonce=5, amount=50)
        service.sign_proposal(self.conn, future, "key1")
        service.sign_proposal(self.conn, future, "key2")
        v = self.view(future)
        self.assertTrue(v["ready"])
        self.assertFalse(v["executable"])  # nonce 5 != current 0
        with self.assertRaises(service.ServiceError):
            service.execute_proposal(self.conn, future)
        # state untouched
        self.assertEqual(service.get_state(self.conn)["nonce"], 0)

    def test_cannot_create_below_current_nonce(self):
        p0 = self.pay(amount=10)
        service.sign_proposal(self.conn, p0, "key1")
        service.sign_proposal(self.conn, p0, "key2")
        service.execute_proposal(self.conn, p0)
        with self.assertRaises(service.ServiceError):
            self.pay(nonce=0)

    def test_insufficient_balance_leaves_everything_untouched(self):
        pid = self.pay(amount=service.DEFAULT_BALANCE + 1)
        service.sign_proposal(self.conn, pid, "key1")
        service.sign_proposal(self.conn, pid, "key2")
        with self.assertRaises(service.ServiceError):
            service.execute_proposal(self.conn, pid)
        state = service.get_state(self.conn)
        self.assertEqual(state["nonce"], 0)
        self.assertEqual(state["balance"], service.DEFAULT_BALANCE)
        self.assertEqual(self.view(pid)["status"], "open")

    def test_input_validation(self):
        with self.assertRaises(service.ServiceError):
            service.create_payment(self.conn, 0, self.k4, 0)       # zero
        with self.assertRaises(service.ServiceError):
            service.create_payment(self.conn, 0, self.k4, -3)      # negative
        with self.assertRaises(service.ServiceError):
            service.create_payment(self.conn, 0, self.k4, 1.5)     # non-int
        with self.assertRaises(service.ServiceError):
            service.create_payment(self.conn, 0, "zz", 1)          # bad hex
        with self.assertRaises(service.ServiceError):
            service.create_rotation(self.conn, 0, self.k1, self.k2)  # in office
        with self.assertRaises(service.ServiceError):
            service.create_rotation(self.conn, 0, self.k4, self.k5)  # old absent

    # -- rotation + back-signing interleaving ----------------------------- #
    def test_rotation_then_back_signing_interleave(self):
        # A pending payment is opened *before* the rotation at a future
        # nonce so it survives the nonce-0 rotation (same-nonce alternatives
        # are invalidated by design).  It carries one signature from key1,
        # a signer who will stay in office.
        p1 = self.pay(nonce=1, amount=300)
        service.sign_proposal(self.conn, p1, "key1")

        # R1: rotate key3 -> key4 at the current nonce 0, fully signed.
        r1 = service.create_rotation(self.conn, 0, self.k3, self.k4)
        for label in ("key1", "key2"):
            service.sign_proposal(self.conn, r1, label)
        service.execute_proposal(self.conn, r1)

        state = service.get_state(self.conn)
        self.assertEqual(state["nonce"], 1)
        roster = service.active_pubkeys(self.conn)
        self.assertIn(self.k4, roster)
        self.assertNotIn(self.k3, roster)

        # The pending payment is still open, and key1 (retained) still counts
        # without re-signing.
        v1 = self.view(p1)
        self.assertEqual(v1["status"], "open")
        self.assertEqual(v1["nonce"], 1)
        self.assertEqual(v1["valid_count"], 1)
        self.assertEqual(v1["valid_signer_pubkeys"], [self.k1])

        # Back-signing *after* the rotation: key3 has left office, so its
        # cryptographically valid signature must not count.
        service.attach_external_signature(
            self.conn, p1, self.k3,
            BUILTIN_KEYS["key3"].sign(
                service.canonical_message(self.view(p1))).hex())
        self.assertEqual(self.view(p1)["valid_count"], 1)

        # The new signer key4 completes the threshold together with key2.
        service.sign_proposal(self.conn, p1, "key4")
        service.sign_proposal(self.conn, p1, "key2")
        v2 = self.view(p1)
        self.assertTrue(v2["executable"])
        # key1 (retained, pre-rotation) + key2 + new key4 all count; key3's
        # post-rotation signature is stored but excluded from the count.
        self.assertEqual(set(v2["valid_signer_pubkeys"]),
                         {self.k1, self.k2, self.k4})
        self.assertEqual(v2["valid_count"], 3)
        service.execute_proposal(self.conn, p1)
        self.assertEqual(
            service.get_state(self.conn)["balance"],
            service.DEFAULT_BALANCE - 300)

        # Finance view must be empty once everything executed.
        ready = service.finance_pending_payments(self.conn, only_ready=True)
        self.assertEqual([p["id"] for p in ready], [])
        events = service.list_roster_events(self.conn)
        self.assertEqual(events[0]["old_pubkey"], self.k3)
        self.assertEqual(events[0]["new_pubkey"], self.k4)

    def test_retained_signatures_survive_rotation_without_resigning(self):
        # A future-nonce proposal signed before the rotation keeps counting
        # after it, because both signers stay in office - no re-signing.
        p1 = self.pay(nonce=1, amount=77)
        service.sign_proposal(self.conn, p1, "key1")
        service.sign_proposal(self.conn, p1, "key2")
        # The rotation removes key3 (not involved in the payment) and moves
        # the nonce from 0 to 1.
        r1 = service.create_rotation(self.conn, 0, self.k3, self.k6)
        service.sign_proposal(self.conn, r1, "key1")
        service.sign_proposal(self.conn, r1, "key2")
        service.execute_proposal(self.conn, r1)

        v = self.view(p1)
        self.assertEqual(v["status"], "open")
        # Both old signatures still verify and both signers remain in office.
        self.assertEqual(v["valid_count"], 2)
        self.assertTrue(v["executable"])  # nonce is now 1

        # Finance view immediately reflects the fully-signed payment under
        # the *new* roster.
        ready = service.finance_pending_payments(self.conn, only_ready=True)
        self.assertEqual([p["id"] for p in ready], [p1])
        service.execute_proposal(self.conn, p1)
        self.assertEqual(service.get_state(self.conn)["nonce"], 2)

    def test_rotation_itself_requires_threshold(self):
        r1 = service.create_rotation(self.conn, 0, self.k2, self.k4)
        service.sign_proposal(self.conn, r1, "key1")
        with self.assertRaises(service.ServiceError):
            service.execute_proposal(self.conn, r1)
        # Roster unchanged.
        self.assertEqual(service.active_pubkeys(self.conn),
                         set(INITIAL_SIGNER_PUBKEYS))
        self.assertEqual(service.get_state(self.conn)["nonce"], 0)

    # -- same-nonce competition ------------------------------------------- #
    def test_same_nonce_competition_invalidates_alternative(self):
        a = self.pay(nonce=0, amount=100)
        b = self.pay(nonce=0, amount=200, payee=self.k5)
        for pid in (a, b):
            service.sign_proposal(self.conn, pid, "key1")
            service.sign_proposal(self.conn, pid, "key2")
        service.execute_proposal(self.conn, a)
        self.assertEqual(self.view(a)["status"], "executed")
        vb = self.view(b)
        self.assertEqual(vb["status"], "invalidated")
        with self.assertRaises(service.ServiceError):
            service.execute_proposal(self.conn, b)
        with self.assertRaises(service.ServiceError):
            service.sign_proposal(self.conn, b, "key3")
        # Only one payment hit the ledger.
        self.assertEqual(len(service.list_ledger(self.conn)), 1)

    def test_rotation_and_payment_compete_at_same_nonce(self):
        pay = self.pay(nonce=0, amount=100)
        rot = service.create_rotation(self.conn, 0, self.k1, self.k4)
        for pid in (pay, rot):
            service.sign_proposal(self.conn, pid, "key1")
            service.sign_proposal(self.conn, pid, "key2")
        service.execute_proposal(self.conn, rot)
        self.assertEqual(self.view(pay)["status"], "invalidated")
        self.assertEqual(service.get_state(self.conn)["nonce"], 1)
        self.assertNotIn(self.k1, service.active_pubkeys(self.conn))
        self.assertEqual(service.list_ledger(self.conn)[0]["kind"],
                         "rotation")

    def test_execution_is_strictly_in_nonce_order(self):
        # Execute nonce 0, then a fully-signed nonce 1 proposal.
        p0 = self.pay(nonce=0, amount=10)
        p1 = self.pay(nonce=1, amount=20)
        for pid in (p0, p1):
            service.sign_proposal(self.conn, pid, "key1")
            service.sign_proposal(self.conn, pid, "key2")
        with self.assertRaises(service.ServiceError):
            service.execute_proposal(self.conn, p1)
        service.execute_proposal(self.conn, p0)
        service.execute_proposal(self.conn, p1)
        self.assertEqual(service.get_state(self.conn)["nonce"], 2)

    # -- finance view ----------------------------------------------------- #
    def test_finance_view_filters_by_current_roster(self):
        ready_pay = self.pay(nonce=0, amount=11)
        service.sign_proposal(self.conn, ready_pay, "key1")
        service.sign_proposal(self.conn, ready_pay, "key2")
        waiting = self.pay(nonce=0, amount=22, payee=self.k5)
        service.sign_proposal(self.conn, waiting, "key1")
        ready = service.finance_pending_payments(self.conn, only_ready=True)
        self.assertEqual([p["id"] for p in ready], [ready_pay])
        all_open = service.finance_pending_payments(self.conn)
        self.assertEqual(len(all_open), 2)


if __name__ == "__main__":
    unittest.main()
