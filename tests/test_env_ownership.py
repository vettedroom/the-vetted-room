"""Ownership preservation for the Creem webhook registration script.

Offline and cross-platform: ``os.chown`` is injected as a fake, so the
behavior is verifiable even on Windows where ``os.chown`` does not exist.
"""

from __future__ import annotations

import pytest

from scripts import register_creem_webhook as reg


@pytest.fixture
def env_file(tmp_path):
    p = tmp_path / ".env"
    p.write_text("CREEM_API_KEY=creem_test_dummy\n", encoding="utf-8")
    return p


# --- _capture_owner -------------------------------------------------------

def test_capture_owner_reads_existing_file(env_file):
    st = env_file.stat()
    assert reg._capture_owner(env_file) == (st.st_uid, st.st_gid)


def test_capture_owner_uses_sudo_uid_for_a_new_file(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setenv("SUDO_GID", "1001")
    missing = tmp_path / "fresh" / ".env"
    assert reg._capture_owner(missing) == (1000, 1001)


def test_capture_owner_falls_back_to_parent_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)
    parent = tmp_path / "fresh"
    parent.mkdir()
    st = parent.stat()
    assert reg._capture_owner(parent / ".env") == (st.st_uid, st.st_gid)


def test_capture_owner_ignores_malformed_sudo_vars(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDO_UID", "not-a-number")
    monkeypatch.setenv("SUDO_GID", "1001")
    parent = tmp_path / "fresh"
    parent.mkdir()
    st = parent.stat()
    assert reg._capture_owner(parent / ".env") == (st.st_uid, st.st_gid)


def test_capture_owner_returns_none_when_nothing_is_known(tmp_path, monkeypatch):
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)
    assert reg._capture_owner(tmp_path / "no_such_dir" / ".env") is None


# --- _write_atomic --------------------------------------------------------

def test_atomic_write_applies_captured_owner(env_file, monkeypatch):
    calls: list = []
    monkeypatch.setattr(reg, "_CHOWN", lambda p, u, g: calls.append((str(p), u, g)))
    monkeypatch.setattr(reg, "_capture_owner", lambda p: (4242, 4242))

    status = reg._write_atomic(env_file, ["A=1", "B=2"])

    assert env_file.read_text(encoding="utf-8") == "A=1\nB=2\n"
    assert calls, "chown must run when the temp file has a different owner"
    assert all(c[1:] == (4242, 4242) for c in calls)
    # The final path (not only the temp file) must carry the restored owner.
    assert any(
        c[0].endswith(".env") and not c[0].endswith(".tmp") for c in calls
    )
    assert "4242:4242" in status and "WARNING" not in status


def test_atomic_write_chowns_temp_before_replace(env_file, monkeypatch):
    events: list = []
    real_replace = reg.os.replace

    def spy_replace(src, dst):
        events.append(("replace", str(src)))
        return real_replace(src, dst)

    monkeypatch.setattr(reg.os, "replace", spy_replace)
    monkeypatch.setattr(
        reg, "_CHOWN", lambda p, u, g: events.append(("chown", str(p)))
    )
    monkeypatch.setattr(reg, "_capture_owner", lambda p: (4242, 4242))

    reg._write_atomic(env_file, ["A=1"])

    kinds = [e[0] for e in events]
    first_replace = kinds.index("replace")
    assert "chown" in kinds[:first_replace], (
        "the temp file must be chowned before the rename, otherwise root "
        "ownership is carried over onto .env"
    )
    assert any(
        e[0] == "chown" and e[1].endswith(".env") and not e[1].endswith(".tmp")
        for e in events[first_replace:]
    ), "the final path must be checked after the rename"


def test_atomic_write_skips_chown_when_owner_already_matches(env_file, monkeypatch):
    calls: list = []
    monkeypatch.setattr(reg, "_CHOWN", lambda *a: calls.append(a))
    st = env_file.stat()
    monkeypatch.setattr(reg, "_capture_owner", lambda p: (st.st_uid, st.st_gid))

    status = reg._write_atomic(env_file, ["A=1"])

    # A non-root process may not chown even to its own uid: calling it here
    # would produce a false WARNING on every normal (non-sudo) run.
    assert calls == []
    assert "preserved" in status


def test_atomic_write_survives_chown_failure(env_file, monkeypatch):
    def boom(path, uid, gid):
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(reg, "_CHOWN", boom)
    monkeypatch.setattr(reg, "_capture_owner", lambda p: (4242, 4242))

    status = reg._write_atomic(env_file, ["CREEM_WEBHOOK_SECRET=whsec_x"])

    # The write itself still succeeds; the failure is reported, not fatal.
    assert env_file.read_text(encoding="utf-8").strip() == (
        "CREEM_WEBHOOK_SECRET=whsec_x"
    )
    assert status.startswith("WARNING:")
    assert "sudo chown 4242:4242" in status


def test_atomic_write_cleans_up_temp_if_replace_fails(env_file, monkeypatch):
    def boom(src, dst):
        raise OSError("simulated rename failure")

    monkeypatch.setattr(reg.os, "replace", boom)
    monkeypatch.setattr(reg, "_CHOWN", None)

    with pytest.raises(OSError):
        reg._write_atomic(env_file, ["CREEM_WEBHOOK_SECRET=whsec_x"])
    assert not (env_file.parent / ".env.tmp").exists(), (
        "a temp file holding the secret must not survive a failed rename"
    )


def test_atomic_write_is_a_noop_on_platforms_without_chown(env_file, monkeypatch):
    monkeypatch.setattr(reg, "_CHOWN", None)
    status = reg._write_atomic(env_file, ["A=1"])
    assert env_file.read_text(encoding="utf-8").strip() == "A=1"
    assert "not applicable" in status


# --- CLI ------------------------------------------------------------------

def test_registration_reports_owner_without_leaking_secret(tmp_path, monkeypatch, capsys):
    env = tmp_path / ".env"
    env.write_text("CREEM_API_KEY=creem_test_dummy\n", encoding="utf-8")
    monkeypatch.setattr(reg, "_CHOWN", lambda *a: None)
    monkeypatch.setattr(reg, "_capture_owner", lambda p: (1000, 1000))
    monkeypatch.setattr(
        reg,
        "create_webhook_endpoint",
        lambda **kw: {"id": "wh_1", "secret": "whsec_TOP_SECRET"},
    )

    assert reg.main(["--env-file", str(env)]) == 0
    out = capsys.readouterr().out
    assert "owner" in out and "1000:1000" in out
    assert "whsec_TOP_SECRET" not in out
    assert "creem_test_dummy" not in out


def test_dry_run_does_not_touch_ownership(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("CREEM_API_KEY=creem_test_dummy\n", encoding="utf-8")
    calls: list = []
    monkeypatch.setattr(reg, "_CHOWN", lambda *a: calls.append(("chown", a)))
    monkeypatch.setattr(
        reg, "_capture_owner", lambda p: calls.append(("capture",)) or (1000, 1000)
    )

    assert reg.main(["--env-file", str(env), "--dry-run"]) == 0
    assert calls == []
