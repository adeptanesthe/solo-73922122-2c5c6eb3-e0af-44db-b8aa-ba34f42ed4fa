"""Web layer.

When Flask is installed (the Docker image) a real Flask application is built.
On a bare interpreter the same handlers are served by a small stdlib WSGI
router, so the drill runs offline anywhere without third-party packages.
Both front ends share one handler layer and one HTML renderer.
"""

from __future__ import annotations

import html
import json as jsonlib
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable

from . import service
from .database import connect, init_db
from .keys import (
    BUILTIN_KEYS,
    INITIAL_SIGNER_PUBKEYS,
    KEY_DIRECTORY,
    LABEL_BY_PUBKEY,
)


# --------------------------------------------------------------------------- #
# Request / response abstractions
# --------------------------------------------------------------------------- #

@dataclass
class Request:
    method: str
    path: str
    query: dict[str, str]
    body: dict[str, Any] = field(default_factory=dict)
    is_json: bool = False
    accepts_json: bool = False

    def get(self, name: str, default: Any = None) -> Any:
        return self.body.get(name, self.query.get(name, default))


@dataclass
class Response:
    status: int = 200
    html: str | None = None
    json: Any = None
    redirect: str | None = None


# --------------------------------------------------------------------------- #
# Handlers
# --------------------------------------------------------------------------- #

def _int_param(req: Request, name: str, default: int | None = None) -> int:
    raw = req.get(name)
    if raw is None or raw == "":
        if default is not None:
            return default
        raise service.ServiceError(f"{name} is required")
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise service.ServiceError(f"{name} must be an integer")


def _wants_json(req: Request) -> bool:
    return req.is_json or req.accepts_json


def handle_index(req: Request, conn) -> Response:
    if _wants_json(req):
        return Response(json=_dashboard_payload(conn))
    return Response(html=render_dashboard(conn, flash=req.query.get("msg"),
                                          error=req.query.get("err")))


def handle_create_payment(req: Request, conn) -> Response:
    pid = service.create_payment(
        conn,
        nonce=_int_param(req, "nonce"),
        payee=str(req.get("payee", "")),
        amount=_int_param(req, "amount"),
    )
    return _after_mutation(req, conn, f"payment proposal #{pid} created",
                           pid)


def handle_create_rotation(req: Request, conn) -> Response:
    pid = service.create_rotation(
        conn,
        nonce=_int_param(req, "nonce"),
        old_pubkey=str(req.get("old_pubkey", "")),
        new_pubkey=str(req.get("new_pubkey", "")),
    )
    return _after_mutation(req, conn,
                           f"rotation proposal #{pid} created", pid)


def handle_sign(req: Request, conn, proposal_id: int) -> Response:
    key = str(req.get("signer", ""))
    view = service.sign_proposal(conn, proposal_id, key)
    return _after_mutation(
        req, conn,
        f"signed proposal #{proposal_id} as {key}; "
        f"{view['valid_count']}/{view['threshold']} valid signatures",
        proposal_id,
    )


def handle_external_signature(req: Request, conn, proposal_id: int) -> Response:
    view = service.attach_external_signature(
        conn, proposal_id,
        pubkey_hex=str(req.get("pubkey", "")),
        signature_hex=str(req.get("signature", "")),
    )
    return Response(json=view) if _wants_json(req) else Response(
        redirect=f"/?msg={urllib.parse.quote('external signature stored')}")


def handle_execute(req: Request, conn, proposal_id: int) -> Response:
    result = service.execute_proposal(conn, proposal_id)
    note = (f"executed proposal #{proposal_id} ({result.kind}) at nonce "
            f"{result.nonce}; balance {result.balance_after}")
    if result.invalidated:
        note += f"; invalidated same-nonce proposals {result.invalidated}"
    return _after_mutation(req, conn, note, proposal_id)


def handle_reset(req: Request, conn) -> Response:
    service.reset(conn)
    service.bootstrap(conn, INITIAL_SIGNER_PUBKEYS)
    return _after_mutation(req, conn,
                           "drill data reset to the initial roster", None)


def handle_api_state(req: Request, conn) -> Response:
    state = dict(service.get_state(conn))
    state["signers"] = [dict(r) for r in service.active_signers(conn)]
    return Response(json=state)


def handle_api_keys(req: Request, conn) -> Response:
    return Response(json={
        "directory": KEY_DIRECTORY,
        "labels": list(BUILTIN_KEYS.keys()),
        "initial_signers": INITIAL_SIGNER_PUBKEYS,
    })


def handle_api_proposals(req: Request, conn) -> Response:
    kind = req.query.get("kind")
    status = req.query.get("status")
    proposals = [
        service.proposal_view(conn, p["id"])
        for p in service.list_proposals(conn, status=status, kind=kind)
    ]
    return Response(json=proposals)


def handle_api_proposal(req: Request, conn, proposal_id: int) -> Response:
    return Response(json=service.proposal_view(conn, proposal_id))


def handle_api_finance(req: Request, conn) -> Response:
    only_ready = req.query.get("ready") in ("1", "true", "yes")
    return Response(json=service.finance_pending_payments(conn, only_ready))


def handle_api_ledger(req: Request, conn) -> Response:
    return Response(json=[dict(r) for r in service.list_ledger(conn)])


def _after_mutation(req: Request, conn, message: str,
                    proposal_id: int | None) -> Response:
    if _wants_json(req):
        payload: dict[str, Any] = {"ok": True, "message": message}
        if proposal_id is not None:
            # The service already committed, so this same connection sees
            # the new rows; no extra connection is needed.
            payload["proposal"] = service.proposal_view(conn, proposal_id)
        return Response(json=payload)
    return Response(
        redirect=f"/?msg={urllib.parse.quote(message)}#p{proposal_id or ''}"
    )


def _dashboard_payload(conn) -> dict:
    state = service.get_state(conn)
    proposals = [
        service.proposal_view(conn, row["id"])
        for row in service.list_proposals(conn)
    ]
    return {
        "state": dict(state),
        "signers": [dict(r) for r in service.active_signers(conn)],
        "proposals": proposals,
        "finance_ready": service.finance_pending_payments(conn, True),
        "ledger": [dict(r) for r in service.list_ledger(conn)],
        "roster_events": [dict(r) for r in service.list_roster_events(conn)],
        "keys": KEY_DIRECTORY,
    }


# --------------------------------------------------------------------------- #
# HTML rendering
# --------------------------------------------------------------------------- #

def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _short(pk: str | None) -> str:
    if not pk:
        return ""
    return _esc(pk[:10] + "…" + pk[-6:])


def _badge(view: dict) -> str:
    if view["status"] != "open":
        color = {"executed": "#2e7d32", "invalidated": "#9e9e9e",
                 "rejected": "#c62828"}.get(view["status"], "#555")
        return f'<span class="badge" style="background:{color}">{_esc(view["status"])}</span>'
    if view["stale"]:
        return '<span class="badge" style="background:#ef6c00">stale (nonce passed)</span>'
    if view["executable"]:
        return '<span class="badge" style="background:#2e7d32">signed – executable</span>'
    if view["ready"]:
        return '<span class="badge" style="background:#1565c0">signed – future nonce</span>'
    return f'<span class="badge" style="background:#757575">{view["valid_count"]}/{view["threshold"]} signed</span>'


def _proposal_details(view: dict) -> str:
    if view["kind"] == "payment":
        return (f"pay {_esc(view['amount'])} → "
                f'<code title="{_esc(view["payee"])}">{_short(view["payee"])}</code>'
                f' <small>({_esc(view.get("label") or "external address")})</small>')
    return (f"rotate out <code>{_short(view['old_pubkey'])}</code> → "
            f"in <code>{_short(view['new_pubkey'])}</code> "
            f"<small>({_esc(LABEL_BY_PUBKEY.get(view['new_pubkey'], ''))})</small>")


def _sign_form(view: dict) -> str:
    if view["status"] != "open":
        return ""
    options = "".join(
        f'<option value="{_esc(label)}">{_esc(label)}</option>'
        for label in sorted(BUILTIN_KEYS)
    )
    return (
        f'<form method="post" action="/proposals/{view["id"]}/sign" class="inline">'
        f'<select name="signer">{options}</select>'
        f'<button type="submit">sign</button></form>'
    )


def _execute_form(view: dict) -> str:
    if not view["executable"]:
        return ""
    return (
        f'<form method="post" action="/proposals/{view["id"]}/execute" '
        f'class="inline" onsubmit="return confirm('
        f'&quot;Execute proposal #{view["id"]}?&quot;)">'
        f'<button type="submit" class="primary">execute</button></form>'
    )


def render_dashboard(conn, flash: str | None = None,
                     error: str | None = None) -> str:
    data = _dashboard_payload(conn)
    state = data["state"]
    signer_rows = "".join(
        f"<tr><td>{_esc(s['label'])}</td>"
        f"<td><code>{_esc(s['pubkey'])}</code></td>"
        f"<td>{_esc(s['installed_at'])}</td></tr>"
        for s in data["signers"]
    )
    key_rows = "".join(
        f"<tr><td>{_esc(label)}</td><td><code>{_esc(pk)}</code></td></tr>"
        for label, pk in sorted(data["keys"].items())
    )

    proposal_rows = []
    for view in data["proposals"]:
        sigs = ", ".join(
            f'{_esc(s["signer_label"] or s["pubkey"][:8])}'
            for s in view["signatures"]
        ) or "—"
        proposal_rows.append(
            f'<tr id="p{view["id"]}">'
            f"<td>#{view['id']}</td>"
            f"<td>{view['nonce']}</td>"
            f"<td>{_esc(view['kind'])}</td>"
            f"<td>{_proposal_details(view)}</td>"
            f"<td>{_badge(view)}</td>"
            f"<td>{sigs}</td>"
            f"<td>{_sign_form(view)} {_execute_form(view)}</td>"
            f"</tr>"
        )
    proposals_table = "".join(proposal_rows) or (
        '<tr><td colspan="7">no proposals yet</td></tr>')

    if data["finance_ready"]:
        ready_items = "".join(
            f"<li>#{v['id']} nonce {v['nonce']}: pay {_esc(v['amount'])} "
            f"→ <code>{_short(v['payee'])}</code> "
            f"({v['valid_count']}/{v['threshold']} valid, "
            f"{'executable now' if v['executable'] else 'future nonce'})</li>"
            for v in data["finance_ready"]
        )
    else:
        ready_items = "<li>no pending payment is fully signed under the current roster.</li>"

    ledger_rows = "".join(
        f"<tr><td>{r['id']}</td><td>{r['nonce']}</td><td>{_esc(r['kind'])}</td>"
        f"<td>{_esc(r.get('payee') or '')}</td>"
        f"<td>{_esc(r.get('amount') if r.get('amount') is not None else '')}</td>"
        f"<td>{_esc(r['balance_after'])}</td><td>{_esc(r['note'])}</td>"
        f"<td>{_esc(r['created_at'])}</td></tr>"
        for r in data["ledger"]
    ) or '<tr><td colspan="8">ledger is empty</td></tr>'

    roster_rows = "".join(
        f"<tr><td>{r['id']}</td><td>{r['nonce']}</td>"
        f"<td><code>{_short(r['old_pubkey'])}</code></td>"
        f"<td><code>{_short(r['new_pubkey'])}</code></td>"
        f"<td>{_esc(r['created_at'])}</td></tr>"
        for r in data["roster_events"]
    ) or '<tr><td colspan="5">no rotations yet</td></tr>'

    current_nonce = state["nonce"]
    signer_options = "".join(
        f'<option value="{_esc(s["pubkey"])}">{_esc(s["label"])} '
        f'({_esc(s["pubkey"][:10])}…)</option>'
        for s in data["signers"]
    )
    active_pks = {s["pubkey"] for s in data["signers"]}
    spare_options = "".join(
        f'<option value="{_esc(pk)}">{_esc(label)}</option>'
        for label, pk in sorted(data["keys"].items()) if pk not in active_pks
    )

    flash_html = ""
    if error:
        flash_html = f'<div class="flash err">{_esc(error)}</div>'
    elif flash:
        flash_html = f'<div class="flash ok">{_esc(flash)}</div>'

    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>多签金库离线演练</title>
<style>
 body {{ font-family: -apple-system, "Segoe UI", sans-serif; margin: 24px;
        color: #212121; background: #fafafa; }}
 h1 {{ font-size: 20px; }} h2 {{ font-size: 16px; margin-top: 28px; }}
 table {{ border-collapse: collapse; width: 100%; background: #fff; }}
 th, td {{ border: 1px solid #ddd; padding: 6px 8px; font-size: 13px;
           text-align: left; vertical-align: middle; }}
 th {{ background: #eceff1; }}
 code {{ font-size: 12px; }}
 .card {{ background: #fff; border: 1px solid #ddd; border-radius: 6px;
          padding: 14px 18px; margin-bottom: 16px; }}
 .inline {{ display: inline; }}
 .badge {{ color: #fff; padding: 2px 8px; border-radius: 10px;
           font-size: 12px; white-space: nowrap; }}
 button {{ padding: 4px 12px; cursor: pointer; }}
 button.primary {{ background: #2e7d32; color: #fff; border: none;
                   border-radius: 4px; }}
 input, select {{ padding: 4px 6px; margin: 2px 4px 2px 0; }}
 .flash {{ padding: 10px 14px; border-radius: 6px; margin-bottom: 14px; }}
 .flash.ok {{ background: #e8f5e9; border: 1px solid #66bb6a; }}
 .flash.err {{ background: #ffebee; border: 1px solid #ef5350; }}
 .muted {{ color: #757575; font-size: 12px; }}
</style></head><body>
<h1>多签金库 · 离线演练页 <span class="muted">(固定门槛 {state['threshold']} 签)</span></h1>
{flash_html}

<div class="card">
  <b>当前 nonce：</b>{current_nonce} &nbsp;|&nbsp;
  <b>余额：</b>{state['balance']} &nbsp;|&nbsp;
  <b>门槛：</b>{state['threshold']} 个不同在任公钥
  <form method="post" action="/reset" class="inline" style="float:right"
        onsubmit="return confirm(&quot;Reset all drill data?&quot;)">
    <button type="submit">重置演练数据</button></form>
</div>

<h2>在任签名人（当前名单）</h2>
<table><tr><th>标签</th><th>公钥 (Ed25519)</th><th>上任时间</th></tr>
{signer_rows}</table>

<h2>财务视图：按当前名单已签齐的待付单</h2>
<div class="card"><ul>{ready_items}</ul>
<p class="muted">换人生效后本列表立即按新名单重新计算；留任者已有签名继续计入。</p></div>

<h2>新建付款提案</h2>
<div class="card"><form method="post" action="/proposals/payment">
  nonce <input name="nonce" size="8" value="{current_nonce}">
  收款地址(hex) <input name="payee" size="42"
    placeholder="32 字节 hex，可填内置公钥">
  金额(正整数) <input name="amount" size="10" placeholder=">0">
  <button type="submit">创建付款提案</button></form></div>

<h2>新建换人提案</h2>
<div class="card"><form method="post" action="/proposals/rotation">
  nonce <input name="nonce" size="8" value="{current_nonce}">
  移出 <select name="old_pubkey">{signer_options}</select>
  移入 <select name="new_pubkey">{spare_options}</select>
  <button type="submit">创建换人提案</button></form></div>

<h2>全部提案（含当前与未来 nonce）</h2>
<table><tr><th>ID</th><th>nonce</th><th>类型</th><th>内容</th><th>状态</th>
<th>已存签名</th><th>操作</th></tr>{proposals_table}</table>

<h2>付款/换人流水账 (ledger)</h2>
<table><tr><th>#</th><th>nonce</th><th>类型</th><th>收款方</th><th>金额</th>
<th>操作后余额</th><th>说明</th><th>时间</th></tr>{ledger_rows}</table>

<h2>换人历史</h2>
<table><tr><th>#</th><th>nonce</th><th>移出</th><th>移入</th><th>时间</th></tr>
{roster_rows}</table>

<h2>内置演练密钥目录（私钥仅存在于进程中，按标签确定性派生）</h2>
<table><tr><th>标签</th><th>公钥</th></tr>{key_rows}</table>
<p class="muted">JSON API: GET /api/state · /api/keys · /api/proposals ·
/api/proposals/&lt;id&gt; · /api/finance?ready=1 · /api/ledger</p>
</body></html>"""


# --------------------------------------------------------------------------- #
# Routing table shared by the Flask and stdlib front ends
# --------------------------------------------------------------------------- #

# (method, compiled regex, handler name) - handler takes (req, conn, *groups)
ROUTES: list[tuple[str, re.Pattern, str]] = [
    ("GET", re.compile(r"^/$"), "index"),
    ("POST", re.compile(r"^/proposals/payment$"), "create_payment"),
    ("POST", re.compile(r"^/proposals/rotation$"), "create_rotation"),
    ("POST", re.compile(r"^/proposals/(\d+)/sign$"), "sign"),
    ("POST", re.compile(r"^/proposals/(\d+)/external-signature$"),
     "external_signature"),
    ("POST", re.compile(r"^/proposals/(\d+)/execute$"), "execute"),
    ("POST", re.compile(r"^/reset$"), "reset"),
    ("GET", re.compile(r"^/api/state$"), "api_state"),
    ("GET", re.compile(r"^/api/keys$"), "api_keys"),
    ("GET", re.compile(r"^/api/proposals$"), "api_proposals"),
    ("GET", re.compile(r"^/api/proposals/(\d+)$"), "api_proposal"),
    ("GET", re.compile(r"^/api/finance$"), "api_finance"),
    ("GET", re.compile(r"^/api/ledger$"), "api_ledger"),
]

_HANDLERS: dict[str, Callable] = {
    "index": handle_index,
    "create_payment": handle_create_payment,
    "create_rotation": handle_create_rotation,
    "sign": handle_sign,
    "external_signature": handle_external_signature,
    "execute": handle_execute,
    "reset": handle_reset,
    "api_state": handle_api_state,
    "api_keys": handle_api_keys,
    "api_proposals": handle_api_proposals,
    "api_proposal": handle_api_proposal,
    "api_finance": handle_api_finance,
    "api_ledger": handle_api_ledger,
}


def dispatch(req: Request, conn) -> Response:
    for method, pattern, name in ROUTES:
        match = pattern.match(req.path)
        if match and method == req.method:
            handler = _HANDLERS[name]
            groups = [int(g) if g.isdigit() else g for g in match.groups()]
            return handler(req, conn, *groups)
    return Response(status=404, html="<h1>404 Not Found</h1>")


def handle_error(req: Request, exc: Exception) -> Response:
    if _wants_json(req):
        return Response(status=400, json={"ok": False, "error": str(exc)})
    if isinstance(exc, service.ServiceError):
        return Response(redirect="/?err=" + urllib.parse.quote(str(exc)))
    raise exc


# --------------------------------------------------------------------------- #
# Flask application (used inside Docker)
# --------------------------------------------------------------------------- #

def create_flask_app():  # pragma: no cover - exercised in the Docker image
    from flask import Flask, request as flask_request, redirect, jsonify

    app = Flask(__name__)

    def build_request() -> Request:
        is_json = flask_request.is_json
        body = flask_request.get_json(silent=True) if is_json else \
            flask_request.form.to_dict()
        return Request(
            method=flask_request.method,
            path=flask_request.path,
            query=flask_request.args.to_dict(),
            body=body or {},
            is_json=is_json,
            accepts_json="application/json"
            in flask_request.headers.get("Accept", ""),
        )

    def send(resp: Response):
        if resp.redirect:
            return redirect(resp.redirect)
        if resp.json is not None:
            return jsonify(resp.json), resp.status
        return resp.html or "", resp.status

    def make_conn():
        conn = connect()
        init_db(conn)
        service.bootstrap(conn, INITIAL_SIGNER_PUBKEYS)
        return conn

    @app.teardown_request
    def _close(exc):  # noqa: ANN001
        if hasattr(flask_request, "_drill_conn"):
            flask_request._drill_conn.close()

    @app.url_value_preprocessor
    def _open(endpoint, args):  # noqa: ANN001
        flask_request._drill_conn = make_conn()

    def call(handler_name, **groups):
        conn = flask_request._drill_conn
        req = build_request()
        try:
            resp = _HANDLERS[handler_name](req, conn, *groups.values())
        except service.ServiceError as exc:
            return send(handle_error(req, exc))
        return send(resp)

    app.add_url_rule("/", view_func=lambda: call("index"))
    app.add_url_rule("/proposals/payment",
                     view_func=lambda: call("create_payment"),
                     methods=["POST"])
    app.add_url_rule("/proposals/rotation",
                     view_func=lambda: call("create_rotation"),
                     methods=["POST"])
    app.add_url_rule("/proposals/<int:proposal_id>/sign",
                     view_func=lambda proposal_id: call(
                         "sign", proposal_id=proposal_id),
                     methods=["POST"])
    app.add_url_rule(
        "/proposals/<int:proposal_id>/external-signature",
        view_func=lambda proposal_id: call(
            "external_signature", proposal_id=proposal_id),
        methods=["POST"])
    app.add_url_rule("/proposals/<int:proposal_id>/execute",
                     view_func=lambda proposal_id: call(
                         "execute", proposal_id=proposal_id),
                     methods=["POST"])
    app.add_url_rule("/reset", view_func=lambda: call("reset"),
                     methods=["POST"])
    app.add_url_rule("/api/state", view_func=lambda: call("api_state"))
    app.add_url_rule("/api/keys", view_func=lambda: call("api_keys"))
    app.add_url_rule("/api/proposals",
                     view_func=lambda: call("api_proposals"))
    app.add_url_rule("/api/proposals/<int:proposal_id>",
                     view_func=lambda proposal_id: call(
                         "api_proposal", proposal_id=proposal_id))
    app.add_url_rule("/api/finance", view_func=lambda: call("api_finance"))
    app.add_url_rule("/api/ledger", view_func=lambda: call("api_ledger"))
    return app


# --------------------------------------------------------------------------- #
# Stdlib WSGI fallback (used when Flask is unavailable)
# --------------------------------------------------------------------------- #

class _StdlibApp:
    def __init__(self):
        self._conn = connect()
        init_db(self._conn)
        service.bootstrap(self._conn, INITIAL_SIGNER_PUBKEYS)

    def __call__(self, environ, start_response):  # noqa: ANN001
        method = environ["REQUEST_METHOD"]
        path = environ["PATH_INFO"] or "/"
        query = {
            k: v[-1] for k, v in urllib.parse.parse_qs(
                environ.get("QUERY_STRING", "")).items()
        }
        ctype = environ.get("CONTENT_TYPE", "")
        accepts = environ.get("HTTP_ACCEPT", "")
        length = int(environ.get("CONTENT_LENGTH") or 0)
        raw = environ["wsgi.input"].read(length) if length else b""
        is_json = "application/json" in ctype
        body: dict[str, Any] = {}
        if raw:
            if is_json:
                try:
                    parsed = jsonlib.loads(raw.decode("utf-8"))
                    body = parsed if isinstance(parsed, dict) else {}
                except jsonlib.JSONDecodeError:
                    body = {}
            else:
                body = dict(urllib.parse.parse_qsl(raw.decode("utf-8")))
        req = Request(method=method, path=path, query=query, body=body,
                      is_json=is_json,
                      accepts_json="application/json" in accepts)
        try:
            resp = dispatch(req, self._conn)
        except service.ServiceError as exc:
            resp = handle_error(req, exc)

        if resp.redirect:
            start_response("303 See Other",
                           [("Location", resp.redirect),
                            ("Content-Type", "text/html; charset=utf-8")])
            return [b""]
        if resp.json is not None:
            payload = jsonlib.dumps(resp.json, ensure_ascii=False).encode()
            start_response(f"{resp.status} ",
                           [("Content-Type",
                             "application/json; charset=utf-8")])
            return [payload]
        start_response(
            f"{resp.status} ",
            [("Content-Type", "text/html; charset=utf-8")])
        return [(resp.html or "").encode("utf-8")]


def create_app():
    """Return a WSGI/Flask application depending on what is installed."""
    try:
        import flask  # noqa: F401
    except ImportError:
        return _StdlibApp()
    return create_flask_app()
