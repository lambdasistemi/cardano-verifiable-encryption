"""The public record of a run of the walkthrough, and the check that a record holds no secret.

    run-record.py write --workdir DIR --tag TAG --date YYYY-MM-DD --answers FILE
                        --transaction-bytes FILE --out DIRECTORY
    run-record.py scan DIRECTORY [--forbid FILE]...
    run-record.py answers LOG

`write` reads what the walkthrough left in the directory it ran in and what the runner collected
from the network: the answers the verifier read, one JSON object a line, and the bytes of the mint
transaction as the service served them. It writes DIRECTORY/record.json only when every fact agrees
with the others: the policy, the transaction and the token name of the mint are the ones the
verifier found; the lookup of the changed ciphertext ended in "not found"; the bytes the service
served are the bytes that were signed. DIRECTORY must not exist.

`scan` fails a record that holds a field the format does not name, a file other than record.json,
or any form of the bytes of a --forbid file (the file, its hexadecimal, and for a text envelope the
key bytes inside it). It reads no network and no key.

`answers` prints, from the log of the recorder, the answers of the last two lookups: the positive
one and the changed-body one."""
import json
import re
import sys
from pathlib import Path

RECORD_FORMAT = 1
# The one fixed set of fields of a record. A field not named here is refused, so a secret cannot
# travel in a field the reader does not expect.
FIELDS = {
    "format", "date", "tag", "revision", "archive_checksum", "setup_manifest", "network",
    "key_holder_public_key", "policy_id", "reference_output", "script_size", "publication",
    "transaction", "token", "inclusion_block", "confirmation_blocks", "public_inputs", "ciphertext",
    "plaintext_hash", "ledger_evidence", "positive_lookup", "changed_body_lookup", "commands",
}
NESTED = {
    "publication": {"id", "fee", "deposit"},
    "transaction": {"id", "size", "fee", "execution_units"},
    "token": {"name", "quantity"},
    "inclusion_block": {"hash", "height", "slot"},
    "ledger_evidence": {"transaction_bytes", "answers"},
    "positive_lookup": {"status", "output"},
    "changed_body_lookup": {"status", "output"},
}
MINIMUM_FORBIDDEN_BYTES = 8


def refuse(message):
    sys.exit(f"run-record.py: {message}")


def text_of(path):
    try:
        return Path(path).read_text()
    except OSError as error:
        refuse(f"cannot read {path}: {error.strerror}")


def bytes_of(path):
    try:
        return Path(path).read_bytes()
    except OSError as error:
        refuse(f"cannot read {path}: {error.strerror}")


def line_value(text, prefix, where):
    """The value of the one line that starts with `prefix`."""
    found = [line[len(prefix):] for line in text.splitlines() if line.startswith(prefix)]
    if len(found) != 1:
        refuse(f"{where} has {len(found)} lines that start with {prefix!r}, not one")
    return found[0]


def number(text, where):
    if not re.fullmatch(r"[0-9]+", text):
        refuse(f"{where}: {text!r} is not a number")
    return int(text)


def single(directory, pattern):
    found = sorted(directory.glob(pattern))
    if len(found) != 1:
        refuse(f"{directory} holds {len(found)} entries named {pattern}, not one")
    return found[0]


def write(arguments):
    options = dict(zip(arguments[::2], arguments[1::2]))
    required = ["--workdir", "--tag", "--date", "--answers", "--transaction-bytes", "--out"]
    if len(arguments) != 2 * len(required) or sorted(options) != sorted(required):
        sys.exit(__doc__)
    work = Path(options["--workdir"])
    out = Path(options["--out"])
    if out.exists():
        refuse(f"{out} exists")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", options["--date"]):
        refuse("the date is not YYYY-MM-DD")
    archive = single(work, "verifiable-encryption-*-x86_64-linux")
    revision = line_value(text_of(archive / "VERSION"), "revision: ", "VERSION")
    checksum = text_of(work / "verifiable-encryption-x86_64-linux.tar.gz.sha256").split()
    if not checksum or not re.fullmatch(r"[0-9a-f]{64}", checksum[0]):
        refuse("the checksum file does not start with a sha256 digest")
    key = bytes_of(work / "key-holder-public-key")
    policy_id = text_of(work / "policy-id").strip()

    mint = text_of(work / "mint-output")
    verified = text_of(work / "verify-output")
    changed = text_of(work / "changed-verify-output")
    for name, expected in (("verify-status", 0), ("changed-verify-status", 3)):
        status = number(text_of(work / name).strip(), name)
        if status != expected:
            refuse(f"{name} is {status}, not {expected}")
    network = line_value(mint, "network: ", "mint-output")
    if network != "preprod":
        refuse(f"the mint was for {network}, not preprod")
    transaction = line_value(mint, "transaction id: ", "mint-output")
    token_name = line_value(mint, "token name: ", "mint-output")
    reference = line_value(mint, "reference output: ", "mint-output")
    if line_value(mint, "quantity: ", "mint-output") != "1":
        refuse("the mint is not of quantity one")
    if line_value(mint, "policy id: ", "mint-output") != policy_id:
        refuse("the policy id of the mint is not the policy id of the key holder's key")
    if line_value(mint, "key: ", "mint-output") != key.hex():
        refuse("the key of the mint is not the key holder's public key")
    if text_of(work / "reference-output").strip() != reference:
        refuse("the reference output of the mint is not the one the run kept")
    fee = number(line_value(mint, "fee: ", "mint-output").removesuffix(" lovelace"), "fee")
    units = re.fullmatch(
        r"memory ([0-9]+), steps ([0-9]+)", line_value(mint, "execution units: ", "mint-output")
    )
    if not units:
        refuse("mint-output: the execution units are not 'memory N, steps N'")

    if not verified.startswith("attested for key "):
        refuse("the verifier did not report the mint attested")
    if line_value(verified, "transaction: ", "verify-output") != transaction:
        refuse("the verifier found another transaction than the one minted")
    if line_value(verified, "policy id: ", "verify-output") != policy_id:
        refuse("the verifier looked under another policy id")
    if line_value(verified, "token name: ", "verify-output") != token_name:
        refuse("the verifier looked for another token name")
    block = re.fullmatch(
        r"([0-9a-f]{64}) \(height ([0-9]+), slot ([0-9]+)\)",
        line_value(verified, "inclusion block: ", "verify-output"),
    )
    if not block:
        refuse("verify-output: the inclusion block is not 'HASH (height N, slot N)'")
    after = number(line_value(verified, "blocks after the inclusion block: ", "verify-output"), "blocks after")
    if not changed.startswith("not found:"):
        refuse("the lookup of the changed ciphertext did not end in 'not found'")

    envelope = json.loads(text_of(work / "mint-transaction"))
    signed = envelope["cborHex"].strip()
    served = text_of(options["--transaction-bytes"]).strip()
    if served != signed:
        refuse("the transaction bytes the service served are not the bytes that were signed")
    answers = []
    for number_, line in enumerate(text_of(options["--answers"]).splitlines(), start=1):
        entry = json.loads(line)
        request = entry.get("request", {})
        if set(entry) != {"request", "date", "response"} or set(request) != {"method", "path", "body"}:
            refuse(f"answer {number_} is not a request, a date and a response")
        answers.append(entry)
    if not answers:
        refuse("no answers were recorded")

    publication = None
    if (work / "publish-output").exists():
        published = text_of(work / "publish-output")
        publication = {
            "id": line_value(published, "transaction id: ", "publish-output"),
            "fee": number(line_value(published, "fee: ", "publish-output").removesuffix(" lovelace"), "fee"),
            "deposit": number(
                line_value(published, "deposit: ", "publish-output").removesuffix(" lovelace"), "deposit"
            ),
        }
    commands = []
    for line in text_of(work / "results.tsv").splitlines():
        _, title, status = line.split("\t")
        if status != "0":
            refuse(f"the step {title!r} ended with status {status}")
        commands.append({"step": title, "status": 0})
    record = {
        "format": RECORD_FORMAT,
        "date": options["--date"],
        "tag": options["--tag"],
        "revision": revision,
        "archive_checksum": checksum[0],
        "setup_manifest": text_of(archive / "manifest.txt"),
        "network": network,
        "key_holder_public_key": key.hex(),
        "policy_id": policy_id,
        "reference_output": reference,
        "script_size": len(bytes.fromhex(text_of(work / "applied-policy").strip())),
        "publication": publication,
        "transaction": {
            "id": transaction,
            "size": len(bytes.fromhex(signed)),
            "fee": fee,
            "execution_units": {"memory": int(units.group(1)), "steps": int(units.group(2))},
        },
        "token": {"name": token_name, "quantity": 1},
        "inclusion_block": {"hash": block.group(1), "height": int(block.group(2)), "slot": int(block.group(3))},
        "confirmation_blocks": after,
        "public_inputs": bytes_of(work / "public-inputs").hex(),
        "ciphertext": bytes_of(work / "ciphertext").hex(),
        "plaintext_hash": bytes_of(work / "plaintext-hash").hex(),
        "ledger_evidence": {"transaction_bytes": served, "answers": answers},
        "positive_lookup": {"status": 0, "output": verified},
        "changed_body_lookup": {"status": 3, "output": changed},
        "commands": commands,
    }
    out.mkdir(parents=True)
    (out / "record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")


def secret_forms(path):
    """Every form in which the bytes of a secret file could reach a record: the file as it is, its
    hexadecimal, and the key bytes inside a text envelope."""
    raw = bytes_of(path)
    forms = {raw, raw.hex().encode()}
    try:
        envelope = json.loads(raw)
        inner = bytes.fromhex(envelope["cborHex"])[2:]
        forms |= {envelope["cborHex"].encode(), inner, inner.hex().encode()}
    except (ValueError, KeyError, TypeError):
        pass
    return {form for form in forms if len(form) >= MINIMUM_FORBIDDEN_BYTES}


def strings(value):
    """Every string of a parsed record, keys and values, at any depth."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from strings(inner)


def encodings(text):
    """The bytes a string stands for, however it was made: as text, or as bytes read as Latin-1."""
    found = {text.encode()}
    try:
        found.add(text.encode("latin-1"))
    except UnicodeEncodeError:
        pass
    return found


def refusals(directory, forbidden):
    """Why a record directory is refused: one line for each reason, none when it is accepted."""
    problems = []
    files = sorted(path for path in directory.rglob("*") if path.is_file())
    for path in files:
        if path.relative_to(directory) != Path("record.json"):
            problems.append(f"{path.relative_to(directory)} is not a file of a record")
    record = directory / "record.json"
    held = b"".join(path.read_bytes() for path in files)
    if not record.is_file():
        problems.append("there is no record.json")
    else:
        try:
            fields = json.loads(record.read_text())
        except ValueError as error:
            problems.append(f"record.json is not JSON: {error}")
        else:
            for name in sorted(set(fields) - FIELDS):
                problems.append(f"record.json holds the field {name}, which the format does not name")
            for name, allowed in NESTED.items():
                inner = fields.get(name)
                if isinstance(inner, dict):
                    for extra in sorted(set(inner) - allowed):
                        problems.append(f"record.json holds {name}.{extra}, which the format does not name")
            # The bytes of a string are what its characters stand for, not how the file escapes them.
            for text in strings(fields):
                held += b"\n" + b"\n".join(encodings(text))
    for secret in forbidden:
        if any(form in held for form in secret_forms(secret)):
            problems.append(f"the record holds bytes of {secret.name}")
    return problems


def scan(arguments):
    if not arguments or (len(arguments) - 1) % 2 or any(a != "--forbid" for a in arguments[1::2]):
        sys.exit(__doc__)
    directory = Path(arguments[0])
    forbidden = [Path(path) for path in arguments[2::2]]
    problems = refusals(directory, forbidden)
    if problems:
        sys.exit("run-record.py: the record is refused:\n  " + "\n  ".join(problems))
    print(f"the record holds no secret: {len(forbidden)} secret files searched for")


def answers(log):
    """The answers of the last two lookups of a recorded run, as lines of JSON. Each lookup starts by
    asking the service for its genesis, so the last two begin at the second-to-last genesis request."""
    entries = [json.loads(line) for line in text_of(log).splitlines()]
    starts = [
        index for index, entry in enumerate(entries)
        if entry["request"]["method"] == "GET" and entry["request"]["path"] == "/genesis"
    ]
    if len(starts) < 2:
        refuse("the log holds fewer than two lookups")
    for entry in entries[starts[-2]:]:
        print(json.dumps(entry))


def main(arguments):
    if arguments[:1] == ["write"]:
        write(arguments[1:])
    elif arguments[:1] == ["scan"]:
        scan(arguments[1:])
    elif arguments[:1] == ["answers"] and len(arguments) == 2:
        answers(arguments[1])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
