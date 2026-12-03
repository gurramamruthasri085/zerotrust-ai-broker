
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path


LOG_FILE = Path(os.environ.get("ZT_AUDIT_LOG", "audit/audit.jsonl"))
KEY_FILE = Path(os.environ.get("ZT_AUDIT_KEY_FILE", "audit/.audit.key"))
ANCHOR_FILE = Path(
    os.environ.get("ZT_AUDIT_ANCHOR_FILE", "audit/.audit.head")
)

_lock = threading.Lock()
ZERO_HASH = "0" * 64


def _get_key():
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not KEY_FILE.exists():
        key = secrets.token_bytes(32)

        try:
            fd = os.open(
                KEY_FILE,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600
            )
            with os.fdopen(fd, "wb") as file:
                file.write(key)
        except FileExistsError:
            pass

    key = KEY_FILE.read_bytes()

    if len(key) != 32:
        raise ValueError("Invalid audit signing key.")

    return key


def _canonical(record):
    return json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str
    ).encode("utf-8")


def _sign(record, previous_hash, key):
    payload = _canonical(record) + previous_hash.encode("ascii")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def _anchor_signature(anchor, key):
    payload = _canonical(anchor)
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def _write_anchor(sequence, last_hash, key):
    ANCHOR_FILE.parent.mkdir(parents=True, exist_ok=True)

    anchor = {
        "version": 1,
        "seq": sequence,
        "head_hash": last_hash
    }

    anchor["mac"] = _anchor_signature(anchor, key)

    temporary_file = ANCHOR_FILE.with_name(
        ANCHOR_FILE.name + ".tmp"
    )

    fd = os.open(
        temporary_file,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600
    )

    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(anchor, file, ensure_ascii=False)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())

    os.replace(temporary_file, ANCHOR_FILE)


def _read_anchor(key):
    if not ANCHOR_FILE.exists():
        raise ValueError(
            "Audit head anchor is missing. Initialize it first."
        )

    with ANCHOR_FILE.open("r", encoding="utf-8") as file:
        anchor = json.load(file)

    actual_mac = anchor.pop("mac")
    expected_mac = _anchor_signature(anchor, key)

    if not hmac.compare_digest(actual_mac, expected_mac):
        raise ValueError("Audit head anchor authentication failed.")

    if anchor.get("version") != 1:
        raise ValueError("Unsupported audit anchor version.")

    return anchor


def _scan_chain(path, key):
    previous_hash = ZERO_HASH
    expected_sequence = 0

    if not path.exists():
        raise ValueError("Audit log does not exist.")

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            try:
                if not line.strip():
                    raise ValueError("Empty audit record.")

                entry = json.loads(line)

                actual_hash = entry.pop("hash")
                stored_previous = entry.get("prev_hash", "")

                if entry.get("seq") != expected_sequence:
                    raise ValueError(
                        "Incorrect or missing sequence number."
                    )

                if stored_previous != previous_hash:
                    raise ValueError(
                        "Previous hash does not match."
                    )

                expected_hash = _sign(
                    entry,
                    previous_hash,
                    key
                )

                if not hmac.compare_digest(
                    actual_hash,
                    expected_hash
                ):
                    raise ValueError(
                        "Record authentication failed."
                    )

                previous_hash = actual_hash
                expected_sequence += 1

            except Exception as error:
                raise ValueError(
                    f"Verification failed at line {line_number}: {error}"
                ) from error

    return expected_sequence - 1, previous_hash, expected_sequence


def initialize_anchor(path):
    """Create an anchor for an existing, intact audit log."""

    key = _get_key()

    if ANCHOR_FILE.exists():
        raise ValueError(
            "Anchor already exists. Refusing to overwrite it."
        )

    last_sequence, last_hash, count = _scan_chain(
        Path(path),
        key
    )

    _write_anchor(last_sequence, last_hash, key)

    print(
        f"Audit head anchored: {count} records, "
        f"last sequence {last_sequence}."
    )

    return True


def record(call, event):
    """Append one signed audit record and update the anchored head."""

    with _lock:
        key = _get_key()

        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 0:
            last_sequence, previous_hash, next_sequence = (
                _scan_chain(LOG_FILE, key)
            )

            anchor = _read_anchor(key)

            if (
                anchor["seq"] != last_sequence
                or anchor["head_hash"] != previous_hash
            ):
                raise ValueError(
                    "Audit log does not match its trusted anchor."
                )
        else:
            previous_hash = ZERO_HASH
            next_sequence = 0

            if ANCHOR_FILE.exists():
                anchor = _read_anchor(key)

                if (
                    anchor["seq"] != -1
                    or anchor["head_hash"] != ZERO_HASH
                ):
                    raise ValueError(
                        "Unexpected anchor for an empty audit log."
                    )
            else:
                _write_anchor(-1, ZERO_HASH, key)

        policy = {}

        if isinstance(call.session, dict):
            policy = call.session.get("policy_result", {})

        entry = {
            "seq": next_sequence,
            "ts": datetime.now(timezone.utc).isoformat(),
            "run_id": call.run_id or "",
            "agent": call.agent,
            "tool": call.tool,
            "decision": event.get("decision", "BLOCK"),
            "reason": event.get("reason", ""),
            "args": call.args,
            "resource": call.resource,
            "action": call.action,
            "classification": policy.get("classification", ""),
            "signals": policy.get("signals", []),
            "risk_score": policy.get("risk_score", 0),
            "approved": event.get("approved", False),
            "executed": event.get("executed", False),
            "is_error": event.get("is_error", False),
            "prev_hash": previous_hash
        }

        entry["hash"] = _sign(entry, previous_hash, key)

        with LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(
                json.dumps(entry, ensure_ascii=False, default=str) + "\n"
            )
            file.flush()
            os.fsync(file.fileno())

        # Update the independently stored head after appending.
        _write_anchor(next_sequence, entry["hash"], key)


def verify(path):
    """Verify the complete chain and its anchored final record."""

    try:
        key = _get_key()

        last_sequence, last_hash, count = _scan_chain(
            Path(path),
            key
        )

        anchor = _read_anchor(key)

        if anchor["seq"] != last_sequence:
            raise ValueError(
                "Audit log length does not match anchored sequence."
            )

        if anchor["head_hash"] != last_hash:
            raise ValueError(
                "Audit log head does not match anchored hash."
            )

        print(f"Audit log verified: {count} records.")
        print("Audit head anchor verified.")
        return True

    except Exception as error:
        print(error)
        return False


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(
            "Usage:\n"
            "  python -m audit.logger verify <audit-log.jsonl>\n"
            "  python -m audit.logger anchor <audit-log.jsonl>"
        )
        sys.exit(2)

    command = sys.argv[1]
    log_path = sys.argv[2]

    if command == "verify":
        sys.exit(0 if verify(log_path) else 1)

    elif command == "anchor":
        try:
            initialize_anchor(log_path)
            sys.exit(0)
        except Exception as error:
            print(error)
            sys.exit(1)

    else:
        print("Unknown command.")
        sys.exit(2)
