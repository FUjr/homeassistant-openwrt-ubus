"""A session rpcd forgot (rpcd restart) is replaced by a new login."""

from __future__ import annotations

import json

from custom_components.openwrt_ubus.Ubus.interface import SessionAccessDenied, Ubus


class _Response:
    status = 200

    def __init__(self, body):
        self._body = body

    async def json(self):
        return self._body


class FakeRpcd:
    """Answers JSON-RPC batches like rpcd: unknown sessions get -32002, an ACL can forbid one object."""

    def __init__(self) -> None:
        self.sessions: set[str] = set()
        self.logins = 0
        self.forbidden: set[str] = set()

    def restart(self) -> None:
        self.sessions.clear()

    async def post(self, url, server_hostname, data, timeout, verify_ssl):
        answers = []
        for call in json.loads(data):
            sid, obj, method = call["params"][:3]
            answer = {"jsonrpc": "2.0", "id": call.get("id")}
            if (obj, method) == ("session", "login"):
                self.logins += 1
                new = f"{self.logins:032d}"
                self.sessions.add(new)
                answer["result"] = [0, {"ubus_rpc_session": new, "expires": 300}]
            elif (obj, method) == ("session", "list") and sid in self.sessions:
                answer["result"] = [0, {"expires": 300}]
            elif (obj, method) == ("session", "destroy"):
                self.sessions.discard(sid)
                answer["result"] = [0]
            elif sid not in self.sessions or obj in self.forbidden:
                answer["error"] = {"code": -32002, "message": "Access denied"}
            else:
                answer["result"] = [0, {"object": obj, "method": method}]
            answers.append(answer)
        return _Response(answers)


def _client(rpcd: FakeRpcd) -> Ubus:
    return Ubus("http://router/ubus", "router", "root", "pw", session=rpcd, timeout=5, verify=False)


async def test_api_call_logs_in_again_after_rpcd_restart() -> None:
    rpcd = FakeRpcd()
    ubus = _client(rpcd)
    assert await ubus.api_call("call", "system", "info") == {"object": "system", "method": "info"}
    assert rpcd.logins == 1

    rpcd.restart()  # the session still looks valid to the client
    assert await ubus.api_call("call", "system", "info") == {"object": "system", "method": "info"}
    assert rpcd.logins == 2


async def test_batch_call_logs_in_again_after_rpcd_restart() -> None:
    from custom_components.openwrt_ubus.Ubus.interface import PreparedCall

    rpcd = FakeRpcd()
    ubus = _client(rpcd)
    await ubus.connect()
    rpcd.restart()

    calls = [PreparedCall("call", "hostapd.phy0-ap0", "get_clients", None, "a"), PreparedCall("call", "iwinfo", "devices", None, "b")]
    results = await ubus.batch_call(calls)

    assert [type(r) for _, r in results] == [dict, dict]
    assert rpcd.logins == 2
    assert len(calls) == 2  # the caller's list is not changed


async def test_forbidden_call_logs_in_at_most_once_per_interval() -> None:
    """A call the ACL really forbids does not cause a login on every poll."""
    rpcd = FakeRpcd()
    rpcd.forbidden.add("mwan3")
    ubus = _client(rpcd)
    await ubus.connect()

    for _ in range(3):
        try:
            await ubus.api_call("call", "mwan3", "status")
        except SessionAccessDenied:
            pass
        else:
            raise AssertionError("expected SessionAccessDenied")
    assert rpcd.logins == 2  # first login + one retry, not one per call
