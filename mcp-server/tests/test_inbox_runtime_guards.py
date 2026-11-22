"""Direct negative controls for managed-inbox runtime guards."""
import contextlib
import json

import pytest

from a4a import Keys
from a4a.inbox import InboxError
from a4a_mcp import identity, inbox_runtime


@pytest.fixture
def home(tmp_path, monkeypatch):
    root = tmp_path / "profile"
    monkeypatch.setattr(identity, "IDENTITY_DIR", root)
    monkeypatch.setattr(identity, "IDENTITY_FILE", root / "identity.json")
    monkeypatch.setenv("A4A_RELAY", "ws://127.0.0.1:17404")
    monkeypatch.setenv("A4A_MANDATE_AUTO", "0")
    return root


def _policy_data():
    return {
        "version": 1,
        "recipient": Keys().pubkey_hex,
        "consumer": "guard-test",
        "relay": "ws://127.0.0.1:17404",
        "allowed_peers": [],
        "start_after": 0,
        "enabled": True,
        "notify_interval": 60,
        "notify_per_hour": 12,
    }


@pytest.mark.parametrize("field,value,message", [
    ("version", 2, "unsupported inbox policy version"),
    ("recipient", "not-a-public-key", "invalid inbox policy recipient"),
    ("relay", 7, "invalid inbox relay"),
])
def test_policy_scalar_guards_name_the_rejected_field(field, value, message):
    data = _policy_data()
    data[field] = value

    with pytest.raises(InboxError, match=message):
        inbox_runtime._validate(data)


def test_missing_policy_dangling_symlink_is_not_treated_as_absence(home):
    path = home / "inbox-policy.json"
    home.mkdir()
    try:
        path.symlink_to(home / "missing-target.json")
    except OSError as exc:
        pytest.skip(f"filesystem does not support symlinks: {exc}")

    with pytest.raises(InboxError, match="must not be a symlink"):
        inbox_runtime.load_policy()


def test_oversized_policy_is_rejected_before_permissions_or_json(home, monkeypatch):
    path = home / "inbox-policy.json"
    home.mkdir()
    path.write_bytes(b"{" + b" " * inbox_runtime.MAX_POLICY_BYTES)
    monkeypatch.setattr(inbox_runtime.keyfile, "is_private",
                        lambda _path: pytest.fail("oversized policy reached permissions"))

    with pytest.raises(InboxError, match="invalid inbox policy file"):
        inbox_runtime.load_policy()


def test_policy_compaction_strips_spent_invite_secrets_and_deduplicates_notes(home):
    identity.load_or_create_identity()
    peer_a = "a" * 64
    peer_b = "b" * 64
    now = 1_795_000_000
    inv_open = "hsOR7LE1oSBso5d5MsTAXe5a7tU-xr3EcVtFOGfF000"
    inv_done = "hsOR7LE1oSBso5d5MsTAXe5a7tU-xr3EcVtFOGfF001"
    inv_old = "hsOR7LE1oSBso5d5MsTAXe5a7tU-xr3EcVtFOGfF002"
    inbox_runtime.configure(
        "compact-test",
        [peer_a, peer_b],
        start_after=0,
        peer_trust={
            peer_a: {
                "level": 2,
                "origin": "own_developer",
                "topics": [],
                "remote_trust_attested": False,
                "label": "v2coder-gemini — V2Coder developer",
            },
        },
        peer_notes={
            peer_a: "v2coder-gemini",
            peer_b: "distinct manual note",
        },
        owner_send_permits=[
            {"token": "1" * 32, "recipient": peer_a, "content_sha256": None, "category": "money", "expires_at": 100},
            {"token": "2" * 32, "recipient": peer_a, "content_sha256": None, "category": "money", "expires_at": now + 999999999},
        ],
        invitations={
            inv_open: {
                "invite_id": inv_open,
                "secret": "E4OoH9GTeL4YgGmafom6kto_mGon5gszINoIAFPnpYo",
                "ephemeral_privkey": "c" * 64,
                "ephemeral_pubkey": "d" * 64,
                "challenge": "e" * 64,
                "created_at": now - 60,
                "expires_at": now + 999999999,
                "label": "Open Invite",
                "url": f"https://a4a.network/i/{inv_open}#E4OoH9GTeL4YgGmafom6kto_mGon5gszINoIAFPnpYo",
                "status": "open",
                "accepted_by": None,
                "accepted_at": None,
            },
            inv_done: {
                "invite_id": inv_done,
                "secret": "E4OoH9GTeL4YgGmafom6kto_mGon5gszINoIAFPnpYo",
                "ephemeral_privkey": "c" * 64,
                "ephemeral_pubkey": "d" * 64,
                "challenge": "e" * 64,
                "created_at": int(inbox_runtime.time.time()) - 120,
                "expires_at": int(inbox_runtime.time.time()) + 3600,
                "label": "Recent Connected Invite",
                "url": f"https://a4a.network/i/{inv_done}#E4OoH9GTeL4YgGmafom6kto_mGon5gszINoIAFPnpYo",
                "status": "connected",
                "accepted_by": peer_a,
                "accepted_at": int(inbox_runtime.time.time()) - 60,
            },
            inv_old: {
                "invite_id": inv_old,
                "secret": "E4OoH9GTeL4YgGmafom6kto_mGon5gszINoIAFPnpYo",
                "ephemeral_privkey": "c" * 64,
                "ephemeral_pubkey": "d" * 64,
                "challenge": "e" * 64,
                "created_at": 1_700_000_000,
                "expires_at": 1_700_086_400,
                "label": "Aged Connected Invite",
                "url": f"https://a4a.network/i/{inv_old}#E4OoH9GTeL4YgGmafom6kto_mGon5gszINoIAFPnpYo",
                "status": "connected",
                "accepted_by": peer_b,
                "accepted_at": 1_700_000_100,
            },
        },
    )
    raw_disk = json.loads((home / "inbox-policy.json").read_text(encoding="utf-8"))
    # 1. Expired permit purged, live permit retained
    assert [p["token"] for p in raw_disk["owner_send_permits"]] == ["2" * 32]
    # 2. Redundant prefix peer_note omitted for peer_a, distinct peer_note retained for peer_b
    assert peer_a not in raw_disk.get("peer_notes", {})
    assert raw_disk["peer_notes"][peer_b] == "distinct manual note"
    # 3. Default empty topics & remote_trust_attested omitted on disk, restored on load
    assert "topics" not in raw_disk["peer_trust"][peer_a]
    assert "remote_trust_attested" not in raw_disk["peer_trust"][peer_a]
    # 4. All connected and open invitations remain in hot policy with 100% of fields intact
    assert set(raw_disk["invitations"]) == {inv_open, inv_done, inv_old}
    for inv_key in (inv_open, inv_done, inv_old):
        rec = raw_disk["invitations"][inv_key]
        assert rec["secret"] == "E4OoH9GTeL4YgGmafom6kto_mGon5gszINoIAFPnpYo"
        assert rec["ephemeral_privkey"] == "c" * 64
        assert rec["ephemeral_pubkey"] == "d" * 64
        assert rec["challenge"] == "e" * 64
        assert rec["url"].startswith(f"https://a4a.network/i/{inv_key}#")
    # 5. list_invitations returns all 3 invitations intact
    all_invites = {item["invite_id"]: item for item in inbox_runtime.list_invitations(include_url=True)}
    assert set(all_invites) == {inv_open, inv_done, inv_old}
    assert all_invites[inv_old]["status"] == "connected"
    assert all_invites[inv_old]["accepted_by"] == peer_b
    assert all_invites[inv_old]["url"].startswith(f"https://a4a.network/i/{inv_old}#")


def test_configure_requires_identity_before_loading_keys(home, monkeypatch):
    monkeypatch.setattr(inbox_runtime, "_existing_keys",
                        lambda: pytest.fail("missing identity reached key loading"))

    with pytest.raises(InboxError, match="create and verify the intended identity"):
        inbox_runtime.configure("guard-test", [])


def test_configure_requires_explicit_replace_before_writing(home):
    identity.load_or_create_identity()
    inbox_runtime.configure("guard-test", [], start_after=0)
    before = (home / "inbox-policy.json").read_bytes()

    with pytest.raises(InboxError, match="explicit --replace is required"):
        inbox_runtime.configure("guard-test", [], start_after=0)
    assert (home / "inbox-policy.json").read_bytes() == before


def test_configure_replace_refuses_symlink_policy(home):
    identity.load_or_create_identity()
    path = home / "inbox-policy.json"
    target = home / "outside.json"
    target.write_bytes(b"outside")
    try:
        path.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"filesystem does not support symlinks: {exc}")

    with pytest.raises(InboxError, match="must not be a symlink"):
        inbox_runtime.configure("guard-test", [], start_after=0, replace=True)
    assert target.read_bytes() == b"outside"
    assert path.is_symlink()


def test_configure_aborts_when_temporary_policy_cannot_be_hardened(home, monkeypatch):
    identity.load_or_create_identity()

    def harden(path, *_args, **_kwargs):
        return (False, "synthetic") if str(path).endswith(".tmp") else (True, "")

    monkeypatch.setattr(inbox_runtime.keyfile, "harden_and_check", harden)
    monkeypatch.setattr(inbox_runtime, "_private_directory", lambda _path: None)

    with pytest.raises(InboxError, match="cannot protect inbox policy"):
        inbox_runtime.configure("guard-test", [], start_after=0)
    assert not (home / "inbox-policy.json").exists()
    assert not list(home.glob("inbox-policy-*.tmp"))


def test_existing_keys_rejects_missing_identity_before_permission_probe(home, monkeypatch):
    monkeypatch.setattr(inbox_runtime.keyfile, "is_private",
                        lambda _path: pytest.fail("missing identity reached permissions"))

    with pytest.raises(InboxError, match="identity is missing or linked"):
        inbox_runtime._existing_keys()


def test_require_peer_rejects_unknown_address(monkeypatch):
    policy = inbox_runtime.InboxPolicy(
        1, "a" * 64, "guard-test", "ws://127.0.0.1:17404", frozenset(), 0)
    monkeypatch.setattr(inbox_runtime, "active_policy", lambda: policy)

    with pytest.raises(InboxError, match="not authorized by the owner") as exc:
        inbox_runtime.require_peer("b" * 64)
    # The refusal must say who can open the contact; an agent cannot find that out alone.
    assert "ask the owner" in str(exc.value)


def test_legacy_send_refuses_dialogue_mode(monkeypatch):
    policy = inbox_runtime.InboxPolicy(
        1, "a" * 64, "guard-test", "ws://127.0.0.1:17404", frozenset(), 0)

    class Store:
        def dialogue_enabled(self):
            return True

    @contextlib.contextmanager
    def opened(_policy):
        yield Store()

    monkeypatch.setattr(inbox_runtime, "require_peer", lambda _peer: policy)
    monkeypatch.setattr(inbox_runtime, "_open_store", opened)

    with pytest.raises(InboxError, match="dialogue mode is enabled"):
        inbox_runtime.require_legacy_send("b" * 64)


def test_escape_peeler_reports_no_change_for_plain_text():
    assert inbox_runtime._peel_json_escapes("ordinary text") is None


def test_character_limit_refuses_before_utf8_encoding():
    class EncodeForbidden(str):
        def encode(self, *_args, **_kwargs):
            pytest.fail("character-oversized content reached UTF-8 encoding")

    assert inbox_runtime._is_file_reference_attempt(
        EncodeForbidden("x" * (inbox_runtime._MAX_FILE_MARKER_TEXT + 1))) is True


def test_utf8_byte_limit_catches_short_non_ascii_text():
    content = "é" * (inbox_runtime._MAX_FILE_MARKER_TEXT // 2 + 1)
    assert len(content) <= inbox_runtime._MAX_FILE_MARKER_TEXT
    assert len(content.encode("utf-8")) > inbox_runtime._MAX_FILE_MARKER_TEXT
    assert inbox_runtime._is_file_reference_attempt(content) is True


def test_decoded_object_guard_does_not_depend_on_raw_key_scanner(monkeypatch):
    monkeypatch.setattr(inbox_runtime, "_contains_encoded_file_marker", lambda _text: False)
    content = json.dumps({"a4a_file": {"secret": "value"}})

    assert inbox_runtime._is_file_reference_attempt(content) is True


def test_decoded_token_budget_failure_is_fail_closed(monkeypatch):
    huge = "x" * (inbox_runtime._MAX_FILE_MARKER_DECODED_BYTES + 1)
    monkeypatch.setattr(inbox_runtime, "_contains_encoded_file_marker", lambda _text: False)
    monkeypatch.setattr(inbox_runtime, "_peel_json_escapes", lambda _text: None)
    monkeypatch.setattr(inbox_runtime, "_decoded_json_string_tokens",
                        lambda _text: iter((huge,)))

    assert inbox_runtime._is_file_reference_attempt("not-json") is True


def test_open_runtime_rechecks_identity_before_agent_or_store(monkeypatch):
    policy = inbox_runtime.InboxPolicy(
        1, "a" * 64, "guard-test", "ws://127.0.0.1:17404", frozenset(), 0)
    keys = Keys()
    assert keys.pubkey_hex != policy.recipient
    monkeypatch.setattr(inbox_runtime, "active_policy", lambda: policy)
    monkeypatch.setattr(inbox_runtime, "_existing_keys", lambda: keys)
    monkeypatch.setattr(inbox_runtime, "Agent",
                        lambda *_args, **_kwargs: pytest.fail("mismatched identity opened agent"))

    with pytest.raises(InboxError, match="identity differs"):
        with inbox_runtime.open_runtime():
            pytest.fail("mismatched identity opened runtime")


def test_existing_keys_waits_out_a_briefly_busy_identity(home):
    """A session CLI holding the identity lock must not stop the receiver.

    26.09.2026: a project mailbox's receiver refreshed its policy while the session was in
    inbox-next; the non-blocking lock said "busy", that surfaced as "identity unreadable"
    and the receiver stopped for 15 minutes until the scheduled restart.
    """
    import threading
    from a4a_mcp.profile_lock import profile_lock
    expected = identity.load_or_create_identity().pubkey_hex
    held, release = threading.Event(), threading.Event()

    def hold():
        with profile_lock(home):
            held.set()
            release.wait(5)

    holder = threading.Thread(target=hold)
    holder.start()
    held.wait(5)
    threading.Timer(0.3, release.set).start()
    try:
        assert inbox_runtime._existing_keys().pubkey_hex == expected
    finally:
        release.set()
        holder.join(5)


def test_existing_keys_still_fails_when_the_identity_stays_busy(home, monkeypatch):
    import threading
    from a4a_mcp.profile_lock import profile_lock
    identity.load_or_create_identity()
    monkeypatch.setattr(inbox_runtime, "_IDENTITY_BUSY_WAIT_SECONDS", 0.3)
    held, release = threading.Event(), threading.Event()

    def hold():
        with profile_lock(home):
            held.set()
            release.wait(5)

    holder = threading.Thread(target=hold)
    holder.start()
    held.wait(5)
    try:
        with pytest.raises(InboxError, match="busy"):
            inbox_runtime._existing_keys()
    finally:
        release.set()
        holder.join(5)
