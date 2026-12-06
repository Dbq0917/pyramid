"""Tests for shared ticket revocation and credential generation.

These tests exercise the incident scenarios from the authentication
revocation work:

* logout on one node is rejected by every other node and after restart;
* changing a password invalidates every ticket previously issued to the
  user while freshly issued tickets keep working;
* previous-generation revocation tables (JSON and CSV/line formats) are
  imported with defaults for missing rows/fields;
* an unreadable/corrupt table is preserved on disk and the store fails open
  instead of locking everyone out;
* writes are atomic and revocations recorded by separate store instances
  merge into the shared table.
"""

from http.cookies import SimpleCookie
import json
from pathlib import Path
import pytest
from webtest import TestApp

from pyramid.authentication import AuthTktAuthenticationPolicy
from pyramid.revocation import RevocationStore, ticket_signature
from pyramid.testing import DummyRequest

SECRET = "revocation-test-secret"
HASHALG = "sha512"
COOKIE_NAME = "auth_tkt"


def make_request(cookie=None):
    request = DummyRequest()
    if cookie is not None:
        request.cookies[COOKIE_NAME] = cookie
    return request


def cookie_value(headers, name=COOKIE_NAME):
    jar = SimpleCookie()
    for header_name, header_value in headers:
        if header_name == "Set-Cookie":
            jar.load(header_value)
    if name not in jar:
        return None
    return jar[name].value


def make_policy(table_path=None, store=None, **options):
    if store is None and table_path is not None:
        store = RevocationStore(str(table_path))
    kwargs = {"secret": SECRET, "hashalg": HASHALG}
    kwargs.update(options)
    return AuthTktAuthenticationPolicy(revocation=store, **kwargs)


def issue_cookie(policy, userid="alice"):
    return cookie_value(policy.remember(make_request(), userid))


class TestRevocationStoreBasics:
    def test_in_memory_store_revokes_ticket(self):
        store = RevocationStore()
        policy = make_policy(store=store)
        cookie = issue_cookie(policy, "alice")

        assert store.is_ticket_revoked(cookie) is False
        record = store.revoke_ticket(cookie, userid="alice", at=1234.0)

        assert record["userid"] == "alice"
        assert record["reason"] == "logout"
        assert store.is_ticket_revoked(cookie) is True
        assert store.is_revoked(cookie) is True
        assert store.ticket_count == 1

        other = issue_cookie(policy, "bob")
        assert store.is_ticket_revoked(other) is False

    def test_revoke_id_matches_identifier(self):
        store = RevocationStore()
        store.revoke_id("ticket-42", reason="manual")
        assert store.is_ticket_revoked("ticket-42") is True
        assert store.revoked_ticket_ids() == ["ticket-42"]

    def test_user_generation_starts_at_zero_and_increments(self):
        store = RevocationStore()
        assert store.user_generation("alice") == 0
        assert store.revoke_user("alice") == 1
        assert store.revoke_user("alice", reason="rotated") == 2
        assert store.get_user_generation("alice") == 2
        assert store.user_generation("bob") == 0
        assert store.user_count == 1

    def test_in_memory_save_is_noop(self):
        store = RevocationStore()
        store.revoke_id("x")
        assert store.save() is store


class TestSharedTableAcrossNodesAndRestart:
    def test_logout_propagates_to_other_nodes_and_survives_restart(
        self, tmp_path
    ):
        table = tmp_path / "revocations.json"

        node_a = make_policy(table)
        cookie = issue_cookie(node_a, "alice")

        # A second node (its own process / policy / store) accepts the ticket.
        node_b = make_policy(table)
        assert node_b.unauthenticated_userid(make_request(cookie)) == "alice"

        # Logout happens on node A with the same pass.
        logout_headers = node_a.forget(make_request(cookie))
        assert logout_headers  # the browser cookie is cleared too

        # Node B immediately rejects the same ticket without any restart.
        assert node_b.unauthenticated_userid(make_request(cookie)) is None

        # A freshly restarted node loads the table from disk and still rejects.
        restarted = make_policy(table)
        assert restarted.unauthenticated_userid(make_request(cookie)) is None

        payload = json.loads(table.read_text(encoding="utf-8"))
        assert payload["format"] == "pyramid-auth-revocation"
        assert payload["version"] == 2
        revoked_users = [
            record.get("userid") for record in payload["tickets"].values()
        ]
        assert "alice" in revoked_users

    def test_revocation_recorded_by_second_store_instance_is_visible(
        self, tmp_path
    ):
        table = tmp_path / "table.json"
        store_one = RevocationStore(table)
        store_two = RevocationStore(table)

        store_one.revoke_id("from-node-one")
        # store_two has a stale in-memory view but refreshes on check.
        assert store_two.is_ticket_revoked("from-node-one") is True

        store_two.revoke_id("from-node-two")
        store_three = RevocationStore(table)
        assert store_three.is_ticket_revoked("from-node-one") is True
        assert store_three.is_ticket_revoked("from-node-two") is True

    def test_concurrent_like_writers_merge_into_one_table(self, tmp_path):
        table = tmp_path / "table.json"
        first = RevocationStore(table)
        second = RevocationStore(table)

        first.revoke_id("id-a")
        second.revoke_id("id-b")  # refreshes then merges on save

        reloaded = RevocationStore(table)
        assert reloaded.ticket_count == 2
        assert reloaded.is_ticket_revoked("id-a")
        assert reloaded.is_ticket_revoked("id-b")
        assert list(tmp_path.glob("*.tmp")) == []


class TestPasswordChangeInvalidatesAllOldTickets:
    def test_all_previously_issued_tickets_die_new_ticket_lives(
        self, tmp_path
    ):
        table = tmp_path / "revocations.json"

        login_node = make_policy(table)
        old_cookie_home = issue_cookie(login_node, "alice")

        # A second ticket for the same user was issued on another node.
        other_node = make_policy(table)
        old_cookie_other = issue_cookie(other_node, "alice")
        assert (
            other_node.unauthenticated_userid(make_request(old_cookie_home))
            == "alice"
        )

        # The account service rotates the credential generation.
        account_store = RevocationStore(table)
        generation = account_store.revoke_user("alice")
        assert generation == 1

        # Every ticket issued before the change is rejected on every node,
        # including a freshly restarted one.
        for old_cookie in (old_cookie_home, old_cookie_other):
            assert (
                make_policy(table).unauthenticated_userid(
                    make_request(old_cookie)
                )
                is None
            )

        # Other users are unaffected.
        bob_cookie = issue_cookie(make_policy(table), "bob")
        assert (
            make_policy(table).unauthenticated_userid(make_request(bob_cookie))
            == "bob"
        )

        # Alice logs in again; the newly issued ticket carries generation 1.
        alice_new = issue_cookie(make_policy(table), "alice")
        assert (
            make_policy(table).unauthenticated_userid(make_request(alice_new))
            == "alice"
        )

        # The generation marker is signed into the ticket's user data.
        _ts, userid, _tokens, user_data = make_policy(
            table
        ).cookie.parse_ticket(SECRET, alice_new, "0.0.0.0", HASHALG)
        assert "authver:1" in user_data

    def test_policy_revoke_user_delegates_to_store(self, tmp_path):
        policy = make_policy(tmp_path / "revocations.json")
        assert policy.revoke_user("alice") == 1
        assert policy.cookie.revocation.user_generation("alice") == 1

    def test_policy_without_store_refuses_user_revocation(self):
        policy = AuthTktAuthenticationPolicy(SECRET, hashalg=HASHALG)
        assert policy.cookie.revocation is None
        with pytest.raises(RuntimeError):
            policy.revoke_user("alice")
        with pytest.raises(RuntimeError):
            policy.revoke_ticket("cookie")


class TestLegacyTableMigration:
    def test_legacy_json_list_of_signatures_and_records(self, tmp_path):
        table = tmp_path / "legacy.json"
        policy = make_policy()  # in-memory policy just to mint a ticket
        cookie = issue_cookie(policy, "carol")
        signature = ticket_signature(cookie, HASHALG)

        legacy_payload = {
            "version": 1,
            "revoked": [
                signature,
                cookie,  # previous table may store the full ticket value
                {"ticket_id": "old-row-1", "userid": "dave"},
            ],
        }
        table.write_text(json.dumps(legacy_payload), encoding="utf-8")

        store = RevocationStore(table)
        assert store.legacy_loaded is True
        assert store.is_ticket_revoked(cookie, hashalg=HASHALG)
        assert store.is_ticket_revoked(signature, hashalg=HASHALG)

        migrated = store._tickets["old-row-1"]
        assert migrated["userid"] == "dave"
        # Missing optional fields are filled with defaults.
        assert migrated["reason"] == "legacy-revoked"
        assert migrated["revoked_at"] is None
        assert migrated["source"] == "legacy"

    def test_legacy_json_mapping_of_ids_to_records(self, tmp_path):
        table = tmp_path / "legacy-map.json"
        table.write_text(
            json.dumps(
                {
                    "pass-1": {"reason": "logout", "userid": "erin"},
                    "pass-2": "bare-id",
                }
            ),
            encoding="utf-8",
        )
        store = RevocationStore(table)
        assert store.is_ticket_revoked("pass-1")
        assert store.is_ticket_revoked("pass-2")
        assert store._tickets["pass-1"]["userid"] == "erin"
        assert store._tickets["pass-2"]["reason"] == "legacy-revoked"

    def test_legacy_csv_with_header_fills_missing_columns(self, tmp_path):
        table = tmp_path / "legacy.csv"
        table.write_text(
            "ticket_id,userid\n" "csv-ticket-1,frank\n" "csv-ticket-2,\n",
            encoding="utf-8",
        )
        store = RevocationStore(table)
        assert store.is_ticket_revoked("csv-ticket-1")
        assert store.is_ticket_revoked("csv-ticket-2")
        first = store._tickets["csv-ticket-1"]
        assert first["userid"] == "frank"
        assert first["reason"] == "legacy-revoked"
        assert first["revoked_at"] is None
        second = store._tickets["csv-ticket-2"]
        assert second["userid"] is None

    def test_legacy_line_oriented_table(self, tmp_path):
        table = tmp_path / "old-revocations.txt"
        table.write_text(
            "# previous generation export\n"
            "line-id-1\n"
            "\n"
            "line-id-2,1700000000,logout\n",
            encoding="utf-8",
        )
        store = RevocationStore(table)
        assert store.is_ticket_revoked("line-id-1")
        assert store.is_ticket_revoked("line-id-2")
        record = store._tickets["line-id-2"]
        assert record["reason"] == "logout"
        assert record["revoked_at"] == 1700000000.0

    def test_empty_table_loads_as_empty(self, tmp_path):
        table = tmp_path / "empty.json"
        table.write_text("   \n", encoding="utf-8")
        store = RevocationStore(table)
        assert store.ticket_count == 0
        assert store.check_ticket("anything") == (False, None)


class TestUnreadableTableFailOpen:
    def test_corrupt_table_is_preserved_and_everyone_still_authenticates(
        self, tmp_path
    ):
        table = tmp_path / "revocations.json"
        broken_bytes = (
            b'{"tickets": {"half-written": '  # power-loss truncation
        )
        table.write_bytes(broken_bytes)

        # Construction / loading must not raise into the request path.
        store = RevocationStore(table)
        assert store.corrupt_path is not None
        preserved = Path(store.corrupt_path)
        assert preserved.exists()
        assert preserved.read_bytes() == broken_bytes
        # The bad original stays until a new write replaces it.
        assert table.read_bytes() == broken_bytes

        policy = make_policy(store=store)
        cookie = issue_cookie(policy, "eve")
        assert policy.unauthenticated_userid(make_request(cookie)) == "eve"

        # A new logout persists a valid current-generation table.
        store.revoke_ticket(cookie)
        payload = json.loads(table.read_text(encoding="utf-8"))
        assert payload["format"] == "pyramid-auth-revocation"

        # The preserved corrupt copy is still available for forensics.
        assert preserved.read_bytes() == broken_bytes

        # Restart picks up the repaired table and honors the new revocation.
        restarted = make_policy(table)
        assert restarted.unauthenticated_userid(make_request(cookie)) is None

    def test_unreadable_path_directory_does_not_break_checks(self, tmp_path):
        table_dir = tmp_path / "table-as-directory"
        table_dir.mkdir()
        store = RevocationStore(table_dir)
        assert store.check_ticket("some-cookie") == (False, None)
        policy = make_policy(store=store)
        cookie = issue_cookie(policy, "grace")
        assert policy.unauthenticated_userid(make_request(cookie)) == "grace"


class TestWsgiNodesEndToEnd:
    @pytest.mark.filterwarnings("ignore::DeprecationWarning")
    def test_two_nodes_share_logout_and_password_change(self, tmp_path):
        from pyramid.authorization import ACLAuthorizationPolicy
        from pyramid.config import Configurator
        from pyramid.response import Response

        table = tmp_path / "shared-revocations.json"
        policy = AuthTktAuthenticationPolicy(
            SECRET, hashalg=HASHALG, revocation=str(table)
        )

        def login_view(request):
            response = Response("login")
            response.headerlist.extend(
                policy.remember(request, request.GET.get("user", "alice"))
            )
            return response

        def who_view(request):
            return Response(request.authenticated_userid or "ANONYMOUS")

        def logout_view(request):
            response = Response("logout")
            response.headerlist.extend(policy.forget(request))
            return response

        config = Configurator()
        config.set_authentication_policy(policy)
        config.set_authorization_policy(ACLAuthorizationPolicy())
        config.add_route("login", "/login")
        config.add_route("who", "/who")
        config.add_route("logout", "/logout")
        config.add_view(login_view, route_name="login")
        config.add_view(who_view, route_name="who")
        config.add_view(logout_view, route_name="logout")
        app = config.make_wsgi_app()

        node_a = TestApp(app)
        node_b = TestApp(app)

        login_response = node_a.get("/login?user=alice")
        cookie_header = [
            header
            for header in login_response.headers.getall("Set-Cookie")
            if header.startswith(f"{COOKIE_NAME}=")
        ][0].split(";", 1)[0]

        assert node_a.get("/who", headers={"Cookie": cookie_header}).text == (
            "alice"
        )
        assert node_b.get("/who", headers={"Cookie": cookie_header}).text == (
            "alice"
        )

        # Logout through node A's interface.
        node_a.get("/logout", headers={"Cookie": cookie_header})
        assert node_b.get("/who", headers={"Cookie": cookie_header}).text == (
            "ANONYMOUS"
        )

        # Password change invalidates the old pass everywhere.
        policy.revoke_user("alice")
        assert node_b.get("/who", headers={"Cookie": cookie_header}).text == (
            "ANONYMOUS"
        )

        # Re-login issues a fresh pass that works on node B.
        relogin = node_a.get("/login?user=alice")
        new_cookie = [
            header
            for header in relogin.headers.getall("Set-Cookie")
            if header.startswith(f"{COOKIE_NAME}=")
        ][0].split(";", 1)[0]
        assert node_b.get("/who", headers={"Cookie": new_cookie}).text == (
            "alice"
        )
