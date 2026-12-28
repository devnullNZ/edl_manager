"""Encryption-key maintenance:  python -m app.keytool status | reencrypt

status    show, per stored secret, whether it can be decrypted and with which key (never the value)
reencrypt re-encrypt every secret readable with ENCRYPTION_KEY_PREVIOUS (or the v1 SECRET_KEY-derived
          key) under the current ENCRYPTION_KEY. Unreadable secrets are reported and left untouched.

Both commands cover the settings and the threat intelligence feed sources.
"""
import sys

from sqlalchemy import inspect, select

from . import db as dbmod
from . import settings_store
from .db import AppSetting
from .intel import rekey


def collect(session) -> dict[str, str]:
    out = {}
    for row in session.scalars(select(AppSetting).where(AppSetting.key.in_(settings_store.SECRET_KEYS))):
        if not row.value:
            continue
        if not row.value.startswith("enc:"):
            out[row.key] = "plaintext"
            continue
        plain, idx = settings_store.decrypt(row.value)
        out[row.key] = "unreadable" if plain is None else ("current-key" if idx == 0 else "older-key")
    return out


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "status"
    if cmd not in ("status", "reencrypt"):
        print(__doc__)
        return 2
    try:
        settings_store.check_encryption_config()
    except settings_store.EncryptionConfigError as exc:
        print(f"ERROR: {exc}")
        return 1
    with dbmod.SessionLocal() as session:
        if cmd == "reencrypt":
            for row in session.scalars(select(AppSetting).where(AppSetting.key.in_(settings_store.SECRET_KEYS))):
                if row.value.startswith("enc:"):
                    plain, idx = settings_store.decrypt(row.value)
                    if plain is not None and idx > 0:
                        row.value = settings_store.encrypt(plain)
            session.commit()
        states = collect(session)
        if inspect(session.get_bind()).has_table("intel_sources"):
            report = (rekey.reencrypt if cmd == "reencrypt" else rekey.examine)(session)
            states.update({f"intel source '{name}' {field}": state
                           for (name, field), state in report.states.items()})
            if cmd == "reencrypt":
                print(f"feed source secrets: {report.reencrypted} re-encrypted, {report.failed} failed, "
                      f"{report.untouched} left as they were (their source has an unreadable value)")
    if not states:
        print("no secrets stored")
    for key, state in sorted(states.items()):
        print(f"{key}: {state}")
    bad = [k for k, v in states.items() if v == "unreadable"]
    if bad:
        print("\nUNREADABLE: restore the original ENCRYPTION_KEY, or re-enter these secrets in the admin "
              "interface. Nothing has been modified or deleted.")
        return 1
    if any(v == "older-key" for v in states.values()):
        print("\nSome secrets are still under an older key. Run:  python -m app.keytool reencrypt")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
