"""End-to-end tests through the stdlib WSGI front end (same handlers Flask
uses), covering form posts, JSON API, redirects and error handling."""

import io
import json
import os
import tempfile
import unittest
import urllib.parse

from app.database import db_path
from app.keys import KEY_DIRECTORY
from app.web import _StdlibApp


class WSGIClient:
    def __init__(self, app):
        self.app = app

    def request(self, method, path, data=None, json_body=False,
                accept_json=False):
        data = data or {}
        if "?" in path:
            raw_path, query_string = path.split("?", 1)
        else:
            raw_path, query_string = path, ""
        if json_body:
            payload = json.dumps(data).encode()
            ctype = "application/json"
        else:
            payload = urllib.parse.urlencode(data).encode()
            ctype = "application/x-www-form-urlencoded"
        environ = {
            "REQUEST_METHOD": method,
            "PATH_INFO": raw_path,
            "QUERY_STRING": query_string,
            "CONTENT_TYPE": ctype,
            "CONTENT_LENGTH": str(len(payload)),
            "HTTP_ACCEPT": "application/json" if accept_json else "text/html",
            "wsgi.input": io.BytesIO(payload),
        }
        captured = {}

        def start_response(status, headers):
            captured["status"] = status
            captured["headers"] = dict(headers)

        body = b"".join(self.app(environ, start_response))
        return captured["status"], captured["headers"], body


class WebTests(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.environ["MULTISIG_DB"] = self.path
        self.client = WSGIClient(_StdlibApp())

    def tearDown(self):
        del os.environ["MULTISIG_DB"]
        os.unlink(self.path)

    def test_index_renders_html(self):
        status, headers, body = self.client.request("GET", "/")
        self.assertTrue(status.startswith("200"))
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn("多签金库", body.decode())

    def test_json_api_state_and_keys(self):
        status, _, body = self.client.request("GET", "/api/state")
        payload = json.loads(body)
        self.assertEqual(payload["nonce"], 0)
        self.assertEqual(len(payload["signers"]), 3)
        status, _, body = self.client.request("GET", "/api/keys")
        self.assertEqual(len(json.loads(body)["labels"]), 9)

    def test_form_flow_create_sign_execute(self):
        # Create payment via form post -> 303 redirect.
        status, headers, _ = self.client.request("POST", "/proposals/payment", {
            "nonce": "0", "payee": KEY_DIRECTORY["key4"], "amount": "120"})
        self.assertTrue(status.startswith("303"))
        self.assertIn("/?msg=", headers["Location"])

        pid = json.loads(
            self.client.request("GET", "/api/proposals")[2])[0]["id"]
        for signer in ("key1", "key2"):
            status, _, _ = self.client.request(
                "POST", f"/proposals/{pid}/sign", {"signer": signer})
            self.assertTrue(status.startswith("303"))
        view = json.loads(self.client.request(
            "GET", f"/api/proposals/{pid}")[2])
        self.assertTrue(view["executable"])

        status, _, body = self.client.request(
            "POST", f"/proposals/{pid}/execute", {}, accept_json=True)
        self.assertTrue(status.startswith("200"))
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        state = json.loads(self.client.request("GET", "/api/state")[2])
        self.assertEqual(state["nonce"], 1)
        self.assertEqual(state["balance"], 1_000_000 - 120)

    def test_json_create_and_validation_error(self):
        status, _, body = self.client.request(
            "POST", "/proposals/payment",
            {"nonce": 0, "payee": "not-hex", "amount": 5},
            json_body=True, accept_json=True)
        self.assertTrue(status.startswith("400"))
        self.assertFalse(json.loads(body)["ok"])

        status, _, body = self.client.request(
            "POST", "/proposals/payment",
            {"nonce": 0, "payee": KEY_DIRECTORY["key5"], "amount": 5},
            json_body=True, accept_json=True)
        self.assertTrue(status.startswith("200"))

    def test_form_error_redirects_with_message(self):
        status, headers, _ = self.client.request("POST", "/proposals/payment", {
            "nonce": "0", "payee": "zz", "amount": "5"})
        self.assertTrue(status.startswith("303"))
        self.assertIn("err=", headers["Location"])

    def test_finance_endpoint_and_404(self):
        status, _, body = self.client.request("GET", "/api/finance?ready=1")
        self.assertEqual(json.loads(body), [])
        status, _, _ = self.client.request("GET", "/nope")
        self.assertTrue(status.startswith("404"))

    def test_reset_endpoint(self):
        self.client.request("POST", "/proposals/payment", {
            "nonce": "0", "payee": KEY_DIRECTORY["key4"], "amount": "10"})
        self.client.request("POST", "/reset", {})
        proposals = json.loads(
            self.client.request("GET", "/api/proposals")[2])
        self.assertEqual(proposals, [])
        state = json.loads(self.client.request("GET", "/api/state")[2])
        self.assertEqual(state["nonce"], 0)
        self.assertEqual(len(state["signers"]), 3)


if __name__ == "__main__":
    unittest.main()
