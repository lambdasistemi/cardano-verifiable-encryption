"""The tools that run the walkthrough on a test network and record the run, executed.

Usage: run-tools-test.py TOOLS-DIRECTORY WALKTHROUGH ARCHIVE-DIRECTORY KOIOS-DATA-DIRECTORY

TOOLS-DIRECTORY holds walkthrough.py, run-record.py and run-test-network-release.sh; WALKTHROUGH is
the page; ARCHIVE-DIRECTORY holds the archive and its checksum file, as a download does;
KOIOS-DATA-DIRECTORY holds the answers recorded from the public service (the protocol parameters). Every case
runs the tool on real inputs: the archive's own program and its own cardano-cli make the keys, the
hashes, the ciphertext and the address that the cases compare with, so no expected value is typed
here. The cases that must refuse each have a control that accepts."""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
TOOLS, WALKTHROUGH, DOWNLOAD, KOIOS_DATA = (Path(argument).resolve() for argument in sys.argv[1:5])
del sys.argv[1:5]

def koios_endpoints():
    """The endpoints of the real service that the tools ask, as (method, path) with their evidence."""
    found = {}
    for line in (TOOLS / "koios-endpoints.txt").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            request, evidence = (part.strip() for part in line.split("|", 1))
            method, path = request.split()
            found[(method, path)] = evidence
    return found


ENDPOINTS = koios_endpoints()
ARCHIVE_NAME = "verifiable-encryption-x86_64-linux.tar.gz"
TAG = "v0.1.0-pre.0"


def run(command, **options):
    options.setdefault("capture_output", True)
    options.setdefault("text", True)
    return subprocess.run([str(part) for part in command], check=False, **options)


def tool(name, *arguments, **options):
    interpreter = ["python3"] if name.endswith(".py") else ["bash"]
    return run([*interpreter, TOOLS / name, *arguments], **options)


class Archive:
    """The archive unpacked once, and its own tools, which make the values the cases compare with."""

    def __init__(self, scratch):
        self.root = scratch / "unpacked"
        self.root.mkdir()
        with tarfile.open(DOWNLOAD / ARCHIVE_NAME) as archive:
            archive.extractall(self.root, filter="data")
        (self.directory,) = self.root.iterdir()

    def program(self, *arguments, **options):
        return run([self.directory / "verifiable-encryption", *arguments], **options)

    def cardano_cli(self, *arguments, **options):
        return run([self.directory / "tools" / "cardano-cli", *arguments], **options)

    def address_of(self, signing_key):
        verification = signing_key.with_suffix(".vkey")
        made = self.cardano_cli(
            "key", "verification-key", "--signing-key-file", signing_key,
            "--verification-key-file", verification,
        )
        assert made.returncode == 0, made.stderr
        built = self.cardano_cli(
            "address", "build", "--payment-verification-key-file", verification, "--testnet-magic", "1",
        )
        assert built.returncode == 0, built.stderr
        return built.stdout.strip()


def secret_forms(path):
    """Every form in which the bytes of a secret file could reach a record: the file as it is, its
    hexadecimal, and the key bytes of a text envelope."""
    raw = Path(path).read_bytes()
    forms = {raw, raw.hex().encode()}
    try:
        envelope = json.loads(raw)
        inner = bytes.fromhex(envelope["cborHex"])[2:]
        forms |= {envelope["cborHex"].encode(), inner, inner.hex().encode()}
    except (ValueError, KeyError, TypeError):
        pass
    return {form for form in forms if len(form) >= 8}


def load_run_record():
    """The record tool as a module, to run its check over many planted records without a process each."""
    spec = importlib.util.spec_from_file_location("run_record", TOOLS / "run-record.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def string_paths(value, path=()):
    """The path to every string value of a parsed record."""
    if isinstance(value, str):
        yield path
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield from string_paths(inner, path + (key,))
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            yield from string_paths(inner, path + (index,))


def fixture_name():
    return hashlib.blake2b(b"record-writer-fixture", digest_size=32).hexdigest()


def tree_bytes(root):
    return b"".join(path.read_bytes() for path in sorted(Path(root).rglob("*")) if path.is_file())


class Environment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = Path(tempfile.mkdtemp(prefix="run-tools."))
        cls.archive = Archive(cls.scratch)
        # A payment key from outside the work directory, made by the archive's own tool.
        cls.outside = cls.scratch / "outside"
        cls.outside.mkdir()
        cls.key = cls.outside / "payment.skey"
        made = cls.archive.cardano_cli(
            "address", "key-gen", "--verification-key-file", cls.outside / "payment.vkey",
            "--signing-key-file", cls.key,
        )
        assert made.returncode == 0, made.stderr
        cls.address = cls.archive.address_of(cls.key)
        cls.work = cls.scratch / "work"
        cls.state = cls.scratch / "state"
        cls.first = tool(
            "run-test-network-release.sh", "--offline", "--local-archive", DOWNLOAD,
            "--work", cls.work, "--state", cls.state, TAG, cls.key,
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.scratch, ignore_errors=True)


class Walkthrough(unittest.TestCase):
    def test_the_programs_it_lists_are_the_ones_it_needs_beyond_the_archive(self):
        listed = tool("walkthrough.py", "programs", WALKTHROUGH)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        names = listed.stdout.split()
        for required in ("bash", "curl", "jq", "xxd", "sha256sum", "tar"):
            self.assertIn(required, names)
        for forbidden in ("just", "cargo", "nix", "git"):
            self.assertNotIn(forbidden, names)

    def test_the_steps_are_the_fenced_commands_in_order_with_their_kind(self):
        with tempfile.TemporaryDirectory() as scratch:
            page = Path(scratch) / "page.md"
            page.write_text(
                "# A page\n\n## Programs beyond the archive\n\n- `bash`\n- `curl`\n\n"
                "```sh\n# Downloads the release.\ncurl one\n```\n\n"
                "```console\nnot a command\n```\n\n"
                "```sh\n# Needs the network.\ncurl two\n```\n\n"
                "```sh\n# Works offline.\nprintf three\n```\n"
            )
            steps = Path(scratch) / "steps"
            made = tool("walkthrough.py", "extract", page, steps)
            self.assertEqual(made.returncode, 0, made.stderr)
            index = [line.split("\t") for line in (steps / "index.tsv").read_text().splitlines()]
            self.assertEqual(
                [(kind, title) for _, kind, title in index],
                [("download", "Downloads the release."), ("network", "Needs the network."),
                 ("offline", "Works offline.")],
            )
            self.assertEqual((steps / f"{index[2][0]}.sh").read_text().splitlines()[-1], "printf three")

    def test_a_block_without_a_title_comment_is_refused(self):
        with tempfile.TemporaryDirectory() as scratch:
            page = Path(scratch) / "page.md"
            page.write_text("## Programs beyond the archive\n\n- `bash`\n\n```sh\nprintf one\n```\n")
            made = tool("walkthrough.py", "extract", page, Path(scratch) / "steps")
            self.assertNotEqual(made.returncode, 0)
            self.assertIn("title", made.stderr)

    def test_the_page_has_one_download_block_before_its_network_blocks(self):
        with tempfile.TemporaryDirectory() as scratch:
            made = tool("walkthrough.py", "extract", WALKTHROUGH, Path(scratch) / "steps")
            self.assertEqual(made.returncode, 0, made.stderr)
            kinds = [line.split("\t")[1] for line in (Path(scratch) / "steps" / "index.tsv").read_text().splitlines()]
            self.assertEqual(kinds.count("download"), 1)
            self.assertIn("network", kinds)
            self.assertLess(kinds.index("download"), kinds.index("network"))
            self.assertIn("offline", kinds)


class Runner(Environment):
    def test_the_first_offline_run_succeeds_and_every_step_exits_zero(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        results = [line.split("\t") for line in (self.work / "results.tsv").read_text().splitlines()]
        self.assertGreater(len(results), 3)
        self.assertEqual({status for _, _, status in results}, {"0"})

    def test_the_decrypted_file_equals_the_original(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        self.assertEqual((self.work / "recovered").read_bytes(), (self.work / "message").read_bytes())
        self.assertGreater((self.work / "message").stat().st_size, 0)

    def test_the_run_names_the_address_its_own_tool_derives_from_the_key(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        printed = re.findall(r"^addr_test1\w+$", self.first.stdout, re.M)
        self.assertEqual(printed, [self.address])

    def test_the_downloaded_archive_was_checked_and_unpacked_in_the_work_directory(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        self.assertEqual(
            (self.work / f"{ARCHIVE_NAME}.sha256").read_text(),
            (DOWNLOAD / f"{ARCHIVE_NAME}.sha256").read_text(),
        )
        self.assertTrue(any(self.work.glob("verifiable-encryption-*-x86_64-linux/verifiable-encryption")))

    def test_no_byte_of_the_signing_key_reaches_what_the_run_wrote_or_said(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        written = tree_bytes(self.work) + tree_bytes(self.state) + (self.first.stdout + self.first.stderr).encode()
        forms = secret_forms(self.key)
        self.assertTrue(forms)
        for form in forms:
            self.assertNotIn(form, written)
        # The control: the same search finds the key where it is.
        where_it_is = self.key.read_bytes() + self.key.read_bytes().hex().encode()
        self.assertTrue(any(form in where_it_is for form in forms))

    def test_a_signing_key_inside_the_work_directory_is_refused_before_anything_runs(self):
        inside = self.scratch / "inside-work"
        inside.mkdir()
        key = inside / "payment.skey"
        shutil.copy(self.key, key)
        made = tool(
            "run-test-network-release.sh", "--offline", "--local-archive", DOWNLOAD,
            "--work", inside, "--state", self.scratch / "state-two", TAG, key,
        )
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("outside", made.stderr)
        self.assertFalse((inside / "results.tsv").exists())

    def test_a_work_or_state_directory_inside_a_checkout_is_refused_and_outside_it_is_accepted(self):
        checkout = self.scratch / "checkout"
        (checkout / "nix").mkdir(parents=True)
        (checkout / "docs").mkdir()
        for name in ("walkthrough.py", "run-record.py", "run-test-network-release.sh"):
            shutil.copy(TOOLS / name, checkout / "nix" / name)
        shutil.copy(WALKTHROUGH, checkout / "docs" / "walkthrough.md")
        self.assertEqual(run(["git", "init", "-q", checkout]).returncode, 0)
        script = checkout / "nix" / "run-test-network-release.sh"

        def invoke(work, state):
            return run(["bash", script, "--offline", "--local-archive", DOWNLOAD, "--work", work,
                        "--state", state, TAG, self.key])

        elsewhere = self.scratch / "elsewhere"
        for work, state in ((checkout / "work", elsewhere / "state-a"), (elsewhere / "work-b", checkout / "state")):
            made = invoke(work, state)
            self.assertNotEqual(made.returncode, 0, made.stdout)
            self.assertIn("outside the repository", made.stderr)
            self.assertFalse((checkout / "work").exists() or (checkout / "state").exists())
            self.assertFalse((elsewhere / "work-b").exists() and any((elsewhere / "work-b").iterdir()))
        # The control: the same script, from the same checkout, with both directories outside it.
        accepted = invoke(elsewhere / "work-c", elsewhere / "state-c")
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)

    def test_a_damaged_archive_stops_the_run_at_the_checksum(self):
        damaged = self.scratch / "damaged"
        damaged.mkdir()
        shutil.copy(DOWNLOAD / f"{ARCHIVE_NAME}.sha256", damaged)
        data = bytearray((DOWNLOAD / ARCHIVE_NAME).read_bytes())
        data[len(data) // 2] ^= 1
        (damaged / ARCHIVE_NAME).write_bytes(bytes(data))
        work = self.scratch / "damaged-work"
        made = tool(
            "run-test-network-release.sh", "--offline", "--local-archive", damaged,
            "--work", work, "--state", self.scratch / "state-three", TAG, self.key,
        )
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("FAILED", made.stdout + made.stderr)
        self.assertFalse(any(work.glob("verifiable-encryption-*/verifiable-encryption")))
        self.assertFalse((work / "plaintext-hash").exists())

    def test_the_environment_holds_the_listed_programs_only_and_no_inherited_variables(self):
        with tempfile.TemporaryDirectory() as scratch:
            page = Path(scratch) / "page.md"
            page.write_text(
                "## Programs beyond the archive\n\n- `bash`\n- `cat`\n\n"
                "```sh\n# Works offline.\nexport -p > environment-seen\nhash awk 2> unlisted-error || printf refused > unlisted-refused\n```\n"
            )
            work = Path(scratch) / "work"
            made = tool(
                "run-test-network-release.sh", "--offline", "--local-archive", DOWNLOAD,
                "--walkthrough", page, "--work", work, "--state", Path(scratch) / "state", TAG, self.key,
                env={**os.environ, "CANARY_VARIABLE": "inherited"},
            )
            self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
            self.assertEqual((work / "unlisted-refused").read_text(), "refused")
            self.assertNotIn("CANARY_VARIABLE", (work / "environment-seen").read_text())
            # The control: the same program is on the path of the test that runs this.
            self.assertIsNotNone(shutil.which("awk"))


class Record(Environment):
    def archive_directory(self):
        (directory,) = self.work.glob("verifiable-encryption-*-x86_64-linux")
        return directory

    def completed(self, scratch):
        """The work directory of the offline run, as a full run would leave it: the offline files
        from the run, and the files the transaction and lookup steps write, made from real values."""
        work = scratch / "work"
        shutil.copytree(self.work, work, symlinks=True)
        directory = next(work.glob("verifiable-encryption-*-x86_64-linux"))
        envelope = {
            "type": "Witnessed Tx ConwayEra",
            "description": "",
            "cborHex": (directory / "example/cost-report/mint-transaction.txt").read_text().strip(),
        }
        (work / "mint-transaction").write_text(json.dumps(envelope))
        shown = self.archive.cardano_cli(
            "conway", "transaction", "txid", "--tx-file", work / "mint-transaction",
        )
        self.assertEqual(shown.returncode, 0, shown.stderr)
        transaction = json.loads(shown.stdout)["txhash"]
        policy = (work / "policy-id").read_text().strip()
        name = fixture_name()
        key = (work / "key-holder-public-key").read_bytes().hex()
        (work / "reference-output").write_text(f"{'ab' * 32}#0\n")
        (work / "mint-output").write_text(
            "development keys, test networks only, whoever ran the setup could forge attestations\n"
            f"key: {key}\npolicy id: {policy}\nreference output: {'ab' * 32}#0\nnetwork: preprod\n"
            f"token name: {name}\nquantity: 1\n"
            "transaction written to mint-transaction (signed)\n"
            f"transaction id: {transaction}\nfee: 431537 lovelace\n"
            "execution units: memory 1234567, steps 987654321\n"
        )
        block = "cd" * 32
        found = (
            f"attested for key {key}\ntransaction: {transaction}\n"
            f"inclusion block: {block} (height 4100000, slot 90000000)\n"
            "blocks after the inclusion block: 3\n"
            f"tip: {'ef' * 32} (height 4100003, slot 90000060)\n"
            "source: Koios at https://preprod.koios.rest/api/v1\nnetwork: preprod\n"
            "confirmation rule: at least 3 blocks after the inclusion block\n"
            f"policy id: {policy}\ntoken name: {name}\n"
            "warning: development keys, test networks only, whoever ran the setup could forge attestations, even for a confirmed mint\n"
        )
        (work / "verify-output").write_text(found)
        (work / "changed-verify-output").write_text(
            "not found: a complete search matched no mint of the token under the policy\n"
        )
        (work / "changed-verify-status").write_text("3\n")
        (work / "verify-status").write_text("0\n")
        evidence = scratch / "transaction-bytes"
        evidence.write_text(envelope["cborHex"])
        answers = scratch / "answers.jsonl"
        answers.write_text(
            json.dumps({
                "request": {"method": "GET", "path": "/genesis", "body": None},
                "date": "2026-12-06",
                "response": "[{\"networkmagic\": 1}]",
            }) + "\n"
        )
        return work, evidence, answers, transaction, policy

    def write(self, scratch, work, evidence, answers, out):
        return tool(
            "run-record.py", "write", "--workdir", work, "--tag", TAG, "--date", "2026-12-06",
            "--answers", answers, "--transaction-bytes", evidence, "--out", out,
        )

    def test_the_record_holds_every_field_of_the_run_with_the_values_the_run_made(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            work, evidence, answers, transaction, policy = self.completed(scratch)
            made = self.write(scratch, work, evidence, answers, scratch / "record")
            self.assertEqual(made.returncode, 0, made.stderr)
            record = json.loads((scratch / "record" / "record.json").read_text())
            directory = next(work.glob("verifiable-encryption-*-x86_64-linux"))
            self.assertEqual(record["date"], "2026-12-06")
            self.assertEqual(record["tag"], TAG)
            self.assertEqual(record["revision"], re.search(r"^revision: (.+)$", (directory / "VERSION").read_text(), re.M).group(1))
            self.assertEqual(record["archive_checksum"], (DOWNLOAD / f"{ARCHIVE_NAME}.sha256").read_text().split()[0])
            self.assertEqual(record["setup_manifest"], (directory / "manifest.txt").read_text())
            self.assertEqual(record["network"], "preprod")
            self.assertEqual(record["key_holder_public_key"], (work / "key-holder-public-key").read_bytes().hex())
            self.assertEqual(record["policy_id"], policy)
            self.assertEqual(record["reference_output"], f"{'ab' * 32}#0")
            self.assertEqual(record["script_size"], len(bytes.fromhex((work / "applied-policy").read_text().strip())))
            self.assertEqual(record["transaction"]["id"], transaction)
            self.assertEqual(record["transaction"]["size"], len(bytes.fromhex((directory / "example/cost-report/mint-transaction.txt").read_text().strip())))
            self.assertEqual(record["transaction"]["fee"], 431537)
            self.assertEqual(record["transaction"]["execution_units"], {"memory": 1234567, "steps": 987654321})
            self.assertEqual(record["token"], {"name": fixture_name(), "quantity": 1})
            self.assertEqual(record["inclusion_block"], {"hash": "cd" * 32, "height": 4100000, "slot": 90000000})
            self.assertEqual(record["confirmation_blocks"], 3)
            self.assertEqual(record["public_inputs"], (work / "public-inputs").read_bytes().hex())
            self.assertEqual(record["ciphertext"], (work / "ciphertext").read_bytes().hex())
            self.assertEqual(record["plaintext_hash"], (work / "plaintext-hash").read_bytes().hex())
            self.assertEqual(record["ledger_evidence"]["transaction_bytes"], evidence.read_text())
            self.assertEqual(
                record["ledger_evidence"]["answers"],
                [json.loads(line) for line in answers.read_text().splitlines()],
            )
            self.assertEqual(record["positive_lookup"]["status"], 0)
            self.assertEqual(record["changed_body_lookup"]["status"], 3)
            self.assertTrue(record["commands"])

    def test_a_run_whose_lookup_names_another_transaction_is_not_recorded(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            work, evidence, answers, transaction, _ = self.completed(scratch)
            honest = self.write(scratch, work, evidence, answers, scratch / "honest")
            self.assertEqual(honest.returncode, 0, honest.stderr)
            verified = (work / "verify-output").read_text()
            (work / "verify-output").write_text(verified.replace(f"transaction: {transaction}", "transaction: " + "00" * 32))
            made = self.write(scratch, work, evidence, answers, scratch / "refused")
            self.assertNotEqual(made.returncode, 0)
            self.assertFalse((scratch / "refused" / "record.json").exists())

    def test_a_record_with_a_planted_secret_fails_the_check_and_a_clean_one_passes(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            work, evidence, answers, _, _ = self.completed(scratch)
            self.assertEqual(self.write(scratch, work, evidence, answers, scratch / "record").returncode, 0)
            secrets = [self.key, work / "key-holder-secret-key", work / "salt-record", work / "message"]
            forbid = [argument for secret in secrets for argument in ("--forbid", secret)]
            clean = tool("run-record.py", "scan", scratch / "record", *forbid)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            # Appended after the document, in the file itself: the command line tool refuses it.
            for secret in secrets:
                for form in secret_forms(secret):
                    planted = scratch / f"planted-{secret.name}-{len(form)}"
                    shutil.copytree(scratch / "record", planted)
                    text = (planted / "record.json").read_bytes()
                    (planted / "record.json").write_bytes(text + b"\n" + form)
                    found = tool("run-record.py", "scan", planted, *forbid)
                    self.assertNotEqual(found.returncode, 0, f"{secret.name} {len(form)}")
                    self.assertIn(secret.name, found.stderr)

    def test_a_secret_inside_any_string_of_the_record_fails_the_check(self):
        """The class, not the instance: every secret in every form, planted in every string the
        record holds (a command's step, an output, a recorded answer, the manifest), written the way
        a JSON writer writes it, so a form the file escapes is still found."""
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        run_record = load_run_record()
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            work, evidence, answers, _, _ = self.completed(scratch)
            self.assertEqual(self.write(scratch, work, evidence, answers, scratch / "record").returncode, 0)
            secrets = [self.key, work / "key-holder-secret-key", work / "salt-record", work / "message"]
            record = json.loads((scratch / "record" / "record.json").read_text())
            paths = list(string_paths(record))
            self.assertGreater(len(paths), 20)
            self.assertEqual(run_record.refusals(scratch / "record", secrets), [])
            planted = scratch / "planted"
            planted.mkdir()
            for path in paths:
                for secret in secrets:
                    for form in secret_forms(secret):
                        changed = json.loads(json.dumps(record))
                        holder = changed
                        for step in path[:-1]:
                            holder = holder[step]
                        holder[path[-1]] = holder[path[-1]] + form.decode("latin-1")
                        (planted / "record.json").write_text(json.dumps(changed))
                        found = run_record.refusals(planted, secrets)
                        self.assertTrue(
                            any(secret.name in line for line in found),
                            f"{secret.name} in {path} as {len(form)} bytes was not found",
                        )

    def test_the_ephemeral_scalar_is_never_written_and_cannot_be_supplied(self):
        """The witness of a proof is the message, the salt and the ephemeral scalar. The message and
        the salt record are files the record check searches for. The scalar is drawn inside
        encrypt-prove, which accepts no option for it and writes three files only; the work
        directory of a run holds exactly the files named here, so a file that began to hold the
        scalar would be a file this test does not know."""
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        directory = self.archive_directory()
        refused = run(
            [directory / "verifiable-encryption", "encrypt-prove", "--ephemeral-scalar", "5",
             self.work / "key-holder-public-key", self.work / "message", self.work / "salt-record",
             self.work / "plaintext-hash", self.work / "c-two", self.work / "p-two", self.work / "i-two"],
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertFalse(any(self.work.glob("*-two")))
        written = {path.name for path in self.work.iterdir()}
        self.assertEqual(
            written - {path.name for path in self.work.glob("verifiable-encryption-*")},  # the archive, its checksum file and the unpacked directory
            {"results.tsv", "message", "salt-record", "plaintext-hash", "ciphertext", "proof",
             "public-inputs", "changed-ciphertext", "key-holder-secret-key", "key-holder-public-key",
             "applied-policy", "policy-id", "recovered", "payment.vkey"},
        )

    def test_a_record_with_a_field_the_format_does_not_know_fails_the_check(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        with tempfile.TemporaryDirectory() as scratch:
            scratch = Path(scratch)
            work, evidence, answers, _, _ = self.completed(scratch)
            self.assertEqual(self.write(scratch, work, evidence, answers, scratch / "record").returncode, 0)
            record = json.loads((scratch / "record" / "record.json").read_text())
            record["signing_key"] = "0" * 8
            (scratch / "record" / "record.json").write_text(json.dumps(record))
            found = tool("run-record.py", "scan", scratch / "record")
            self.assertNotEqual(found.returncode, 0)
            self.assertIn("signing_key", found.stderr)

    def test_a_changed_ciphertext_differs_in_one_body_byte_and_fails_on_the_hash_not_on_the_modulus(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        original = (self.work / "ciphertext").read_bytes()
        changed = (self.work / "changed-ciphertext").read_bytes()
        self.assertEqual(len(changed), len(original))
        self.assertEqual(sum(a != b for a, b in zip(original, changed)), 1)
        self.assertEqual(original[:64], changed[:64])
        directory = self.archive_directory()
        opened = run(
            [directory / "verifiable-encryption", "decrypt", self.work / "key-holder-secret-key",
             self.work / "changed-ciphertext", self.work / "plaintext-hash", self.work / "never-written"],
        )
        self.assertNotEqual(opened.returncode, 0)
        self.assertIn("the plaintext hash of the opened fields is not the given plaintext hash", opened.stderr)
        self.assertNotIn("modulus", opened.stderr)
        self.assertFalse((self.work / "never-written").exists())


class FakeChain(BaseHTTPRequestHandler):
    """A stand-in for the public service that serves one funded output, accepts submissions and shows
    every output the walkthrough asks about as unspent (the published policy at index 0, plain
    change at 1) unless it is told to hide them. It answers by what it was asked: method, path and
    body."""
    funding = "aa" * 32 + "#0"
    address = ""
    work = None
    parameters = ""
    submissions = []
    hidden = False
    lose_the_answer = False
    leak = ""
    reference_mode = ""
    watched = None
    watched_was_used = False

    def output(self, reference):
        transaction, index = reference.split("#")
        entry = {"tx_hash": transaction, "tx_index": int(index), "is_spent": False,
                 "address": self.address, "asset_list": [], "reference_script": None}
        if reference == self.funding:
            entry["value"] = "20000000"
        elif self.hidden:
            return None
        elif index == "0":
            entry["value"] = "9000000"
            entry["reference_script"] = {"type": "plutusV3", "bytes": self.script, "hash": self.policy_id,
                                         "size": len(self.script) // 2}
        else:
            entry["value"] = "20000000"
        return entry

    def reply(self, status, text):
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(text.encode())

    @property
    def script(self):
        return (self.work / "applied-policy").read_text().strip()

    @property
    def policy_id(self):
        return (self.work / "policy-id").read_text().strip()

    def target(self):
        if self.watched is not None and any(self.watched.iterdir()):
            type(self).watched_was_used = True
        return self.path.removeprefix("/api/v1")

    def serves(self, method, route):
        """A stand-in answers the endpoints of the real service and no other, whatever it could do."""
        if (method, route) in ENDPOINTS:
            return True
        self.reply(404, "the real service has no such endpoint")
        return False

    def do_GET(self):
        route = self.target().split("?")[0]
        if not self.serves("GET", route):
            return
        if route == "/genesis":
            self.reply(200, '[{"networkmagic": "1"%s}]' % self.leak)
        elif route == "/cli_protocol_params":
            self.reply(200, self.parameters)
        elif not self.history(route, b""):
            self.reply(404, "unknown")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        route = self.target()
        if not self.serves("POST", route):
            return
        if route == "/submittx":
            self.submissions.append(body)
            self.submitted(body)
            if self.lose_the_answer:
                self.connection.close()
                return
            self.reply(200, '"accepted"')
        elif route == "/address_info":
            self.reply(200, json.dumps([{"utxo_set": [
                {"tx_hash": self.funding.split("#")[0], "tx_index": 0, "value": "20000000", "asset_list": []}]}]))
        elif route == "/utxo_info":
            asked = json.loads(body)["_utxo_refs"]
            if self.reference_mode == "503" and any(each != self.funding for each in asked):
                self.reply(503, "the service is busy")
                return
            entries = [entry for entry in map(self.output, asked) if entry]
            if self.reference_mode == "no_script":
                for entry in entries:
                    entry.pop("reference_script")
            self.reply(200, json.dumps(entries))
        elif not self.history(route, body):
            self.reply(404, "unknown")

    def submitted(self, body):
        """What a service does with an accepted submission; the plain stand-in does nothing."""

    def history(self, route, body):
        """Answers of the history endpoints; the plain stand-in has none."""
        return False

    def log_message(self, *arguments):
        pass


class FakeHistory(FakeChain):
    """The same service with a history: once the second submission (the mint) has arrived, one block
    holds that transaction and three blocks follow it, linked to each other. It names the token the
    verifier asks for by the public inputs of the run, which it reads when asked, and finds the
    transaction identifier with the archive's own tool."""
    archive = None
    mint_id = None
    mint_hex = None
    followers = 3
    partial_cbor = False

    @classmethod
    def block(cls, number):
        return hashlib.sha256(f"block {number}".encode()).hexdigest()

    def name(self):
        return hashlib.blake2b((self.work / "public-inputs").read_bytes()[64:192], digest_size=32).hexdigest()

    def submitted(self, body):
        if len(self.submissions) == 2:
            cls = type(self)
            cls.mint_hex = body.hex()
            envelope = Path(tempfile.mkdtemp()) / "submitted"
            envelope.write_text(json.dumps({"type": "Witnessed Tx ConwayEra", "description": "", "cborHex": cls.mint_hex}))
            shown = self.archive.cardano_cli("conway", "transaction", "txid", "--tx-file", envelope)
            cls.mint_id = json.loads(shown.stdout)["txhash"]

    def history(self, route, body):
        policy = self.policy_id
        found = self.mint_id is not None
        if route.startswith("/asset_history"):
            query = dict(part.split("=") for part in self.target().split("?")[1].split("&"))
            rows = []
            if found and query["_asset_policy"] == policy and query["_asset_name"] == self.name():
                rows = [{"policy_id": policy, "asset_name": self.name(),
                         "minting_txs": [{"tx_hash": self.mint_id, "quantity": "1"}]}]
            self.reply(200, json.dumps(rows))
        elif route == "/tx_info" and found:
            self.reply(200, json.dumps([{
                "tx_hash": self.mint_id, "block_hash": self.block(0), "block_height": 4100000,
                "absolute_slot": 90000000,
                "assets_minted": [{"policy_id": policy, "asset_name": self.name(), "quantity": "1"}]}]))
        elif route == "/tip":
            last = self.followers
            self.reply(200, json.dumps([{"hash": self.block(last), "block_height": 4100000 + last,
                                         "abs_slot": 90000000 + 20 * last}]))
        elif route == "/block_info":
            wanted = json.loads(body)["_block_hashes"][0]
            rows = [{"hash": self.block(i), "block_height": 4100000 + i,
                     "parent_hash": self.block(i - 1) if i else "00" * 32,
                     "child_hash": self.block(i + 1) if i < self.followers else None}
                    for i in range(self.followers + 1) if self.block(i) == wanted]
            self.reply(200, json.dumps(rows))
        elif route == "/tx_cbor":
            asked = json.loads(body)["_tx_hashes"]
            self.reply(206 if self.partial_cbor else 200, json.dumps(
                [{"tx_hash": self.mint_id, "cbor": self.mint_hex}] if found and asked == [self.mint_id] else []))
        else:
            return False
        return True


class Publication(Environment):
    """The publication step of the walkthrough against a service that serves one funded output."""

    def serve(self, hidden):
        chain = type("Chain", (FakeChain,), {
            "address": self.address, "hidden": hidden, "submissions": [],
            "parameters": json.loads((KOIOS_DATA / "protocol-parameters.json").read_text())["response"],
        })
        server = ThreadingHTTPServer(("127.0.0.1", 0), chain)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        return chain, f"http://127.0.0.1:{server.server_port}"

    def publish(self, name, state, url, chain):
        work = self.scratch / name
        chain.work = work
        made = tool(
            "run-test-network-release.sh", "--local-archive", DOWNLOAD, "--work", work, "--state", state,
            "--koios-url", url, "--env", "wait_seconds=0", "--env", "wait_attempts=3",
            "--until", "Needs the network. Publish the policy", TAG, self.key,
        )
        return made, work

    def test_the_policy_is_published_once_and_a_later_run_reuses_the_output(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        chain, url = self.serve(hidden=False)
        state = self.scratch / "state-publication"
        made, work = self.publish("publish-first", state, url, chain)
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        self.assertEqual(len(chain.submissions), 1)
        identifier = re.search(r"^transaction id: (\w+)$", (work / "publish-output").read_text(), re.M).group(1)
        self.assertEqual((state / "reference-output").read_text().strip(), f"{identifier}#0")
        envelope = json.loads((work / "publication-transaction").read_text())
        self.assertEqual(chain.submissions[0], bytes.fromhex(envelope["cborHex"]))
        again, second = self.publish("publish-again", state, url, chain)
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(len(chain.submissions), 1, "a later run published the policy again")
        self.assertEqual((state / "reference-output").read_text().strip(), f"{identifier}#0")
        self.assertFalse((second / "publication-transaction").exists())

    def test_a_run_that_stops_while_it_waits_has_kept_the_output_and_the_next_run_does_not_publish(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        chain, url = self.serve(hidden=True)
        state = self.scratch / "state-timeout"
        made, work = self.publish("timeout-first", state, url, chain)
        self.assertNotEqual(made.returncode, 0)
        self.assertEqual(len(chain.submissions), 1)
        identifier = re.search(r"^transaction id: (\w+)$", (work / "publish-output").read_text(), re.M).group(1)
        self.assertTrue((state / "reference-output").exists(), "the reference output was not kept")
        self.assertEqual((state / "reference-output").read_text().strip(), f"{identifier}#0")
        chain.hidden = False
        later, _ = self.publish("timeout-later", state, url, chain)
        self.assertEqual(later.returncode, 0, later.stdout + later.stderr)
        self.assertEqual(len(chain.submissions), 1, "the next run published the policy again")

    def test_a_submission_the_network_accepted_but_the_run_never_heard_of_is_not_published_again(self):
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        chain, url = self.serve(hidden=False)
        chain.lose_the_answer = True
        state = self.scratch / "state-lost-answer"
        made, work = self.publish("lost-first", state, url, chain)
        self.assertNotEqual(made.returncode, 0)
        self.assertEqual(len(chain.submissions), 1)
        identifier = re.search(r"^transaction id: (\w+)$", (work / "publish-output").read_text(), re.M).group(1)
        self.assertTrue((state / "reference-output").exists(), "the reference output was not kept")
        self.assertEqual((state / "reference-output").read_text().strip(), f"{identifier}#0")
        chain.lose_the_answer = False
        later, _ = self.publish("lost-later", state, url, chain)
        self.assertEqual(later.returncode, 0, later.stdout + later.stderr)
        self.assertEqual(len(chain.submissions), 1, "the next run published the policy again")

    def test_a_kept_output_that_cannot_be_confirmed_stops_the_run_and_nothing_is_published_again(self):
        """Three answers to the question about a kept output that is not 'holds': a failing service, an
        answer without the script, and an output that does not exist (a publication that may still be
        waiting for a block). In each the run stops, says to run again later, and does not publish."""
        self.assertEqual(self.first.returncode, 0, self.first.stdout + self.first.stderr)
        for name, mode, hidden in (("busy", "503", False), ("no-script", "no_script", False), ("pending", "", True)):
            chain, url = self.serve(hidden=False)
            chain.lose_the_answer = True
            state = self.scratch / f"state-{name}"
            self.publish(f"{name}-first", state, url, chain)
            kept = (state / "reference-output").read_text()
            chain.lose_the_answer = False
            chain.hidden, chain.reference_mode = hidden, mode
            again, work = self.publish(f"{name}-later", state, url, chain)
            self.assertNotEqual(again.returncode, 0, name)
            self.assertEqual(len(chain.submissions), 1, f"{name}: the policy was published again")
            self.assertIn("run again later", again.stdout + again.stderr, name)
            self.assertEqual((state / "reference-output").read_text(), kept, name)
            self.assertFalse((work / "publication-transaction").exists(), name)


class RecordedRun(Environment):
    """The whole walkthrough, run against a service that has a history, with the recorder in front of
    it: the record it leaves, and the replay of that record by the archive's own program."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        chain = type("History", (FakeHistory,), {
            "address": cls.address, "submissions": [], "archive": cls.archive, "mint_id": None,
            "parameters": json.loads((KOIOS_DATA / "protocol-parameters.json").read_text())["response"],
            "work": cls.scratch / "full",
        })
        cls.chain = chain
        server = ThreadingHTTPServer(("127.0.0.1", 0), chain)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.server = server
        cls.records = cls.scratch / "records"
        cls.full = tool(
            "run-test-network-release.sh", "--local-archive", DOWNLOAD, "--work", cls.scratch / "full",
            "--state", cls.scratch / "full-state", "--koios-url", f"http://127.0.0.1:{server.server_port}",
            "--record", cls.records, "--program", cls.archive.directory / "verifiable-encryption",
            "--env", "wait_seconds=0", "--env", "wait_attempts=3", TAG, cls.key,
        )

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        super().tearDownClass()

    def record_directory(self):
        self.assertEqual(self.full.returncode, 0, self.full.stdout + self.full.stderr)
        (directory,) = self.records.iterdir()
        return directory

    def altered(self, change):
        """A copy of the record with `change` applied to its parsed content."""
        copy = Path(tempfile.mkdtemp(dir=self.scratch)) / "record"
        shutil.copytree(self.record_directory(), copy)
        record = json.loads((copy / "record.json").read_text())
        change(record)
        (copy / "record.json").write_text(json.dumps(record))
        return copy

    def replay(self, directory):
        return self.archive.program("check-run", directory)

    def test_the_whole_walkthrough_ends_well_and_leaves_one_record_that_holds_no_secret(self):
        directory = self.record_directory()
        self.assertRegex(directory.name, rf"^\d{{4}}-\d{{2}}-\d{{2}}-{re.escape(TAG)}$")
        record = json.loads((directory / "record.json").read_text())
        self.assertEqual(record["transaction"]["id"], self.chain.mint_id)
        self.assertEqual(record["ledger_evidence"]["transaction_bytes"], self.chain.mint_hex)
        history = [a for a in record["ledger_evidence"]["answers"] if a["request"]["path"].startswith("/asset_history")]
        self.assertEqual(len({a["request"]["path"] for a in history}), 2)
        self.assertEqual(sorted(a["response"] == "[]" for a in history), [False, True])
        work = self.scratch / "full"
        secrets = [self.key, work / "key-holder-secret-key", work / "salt-record", work / "message"]
        clean = tool("run-record.py", "scan", directory, *[a for s in secrets for a in ("--forbid", s)])
        self.assertEqual(clean.returncode, 0, clean.stderr)

    def test_the_program_of_the_archive_replays_the_record_offline_and_says_what_it_checked(self):
        directory = self.record_directory()
        made = self.replay(directory)
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        for expected in ("body digest", "token name", "policy id", "transaction bytes", "mint entries",
                         "confirmation", "positive lookup: attested", "changed-body lookup: not found"):
            self.assertIn(expected, made.stdout)
        self.assertEqual(made.stdout.strip().splitlines()[-1], "pass")

    def test_a_record_with_one_changed_byte_of_the_transaction_is_refused(self):
        def change(record):
            text = record["ledger_evidence"]["transaction_bytes"]
            record["ledger_evidence"]["transaction_bytes"] = text[:40] + ("0" if text[40] != "0" else "1") + text[41:]
        made = self.replay(self.altered(change))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("transaction bytes", made.stdout + made.stderr)

    def test_a_record_with_a_changed_block_answer_is_refused(self):
        def change(record):
            for answer in record["ledger_evidence"]["answers"]:
                if answer["request"]["path"] == "/block_info":
                    answer["response"] = answer["response"].replace("4100001", "4100002")
        made = self.replay(self.altered(change))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("positive lookup", made.stdout + made.stderr)

    def test_a_record_whose_ciphertext_is_changed_is_refused_at_the_token_name(self):
        def change(record):
            text = record["ciphertext"]
            record["ciphertext"] = text[:-2] + ("00" if text[-2:] != "00" else "01")
        made = self.replay(self.altered(change))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("token name", made.stdout + made.stderr)

    def test_a_record_that_lacks_the_answer_of_the_changed_body_lookup_is_refused(self):
        def change(record):
            answers = record["ledger_evidence"]["answers"]
            record["ledger_evidence"]["answers"] = [a for a in answers if a["response"] != "[]"]
        made = self.replay(self.altered(change))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("changed-body lookup", made.stdout + made.stderr)

    def test_a_record_whose_transaction_is_genuine_but_mints_nothing_is_refused_at_the_mint_entries(self):
        """The publication transaction of the same run is a real signed transaction with a real
        identifier that mints nothing. Everything about it is consistent with a record except that it
        is not the mint."""
        work = self.scratch / "full"
        envelope = json.loads((work / "publication-transaction").read_text())
        shown = self.archive.cardano_cli("conway", "transaction", "txid", "--tx-file", work / "publication-transaction")
        self.assertEqual(shown.returncode, 0, shown.stderr)
        fee = int(re.search(r"^fee: (\d+) lovelace$", (work / "publish-output").read_text(), re.M).group(1))

        def change(record):
            record["ledger_evidence"]["transaction_bytes"] = envelope["cborHex"]
            record["transaction"].update({"id": json.loads(shown.stdout)["txhash"], "fee": fee,
                                          "size": len(bytes.fromhex(envelope["cborHex"]))})
        made = self.replay(self.altered(change))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("mint entries", made.stdout + made.stderr)
        self.assertIn("transaction bytes", made.stdout)

    def test_a_record_whose_mint_has_an_extra_entry_or_a_quantity_of_two_is_refused_at_the_mint_entries(self):
        """Transaction bytes and recorded identifier agree in each control, the identifier found by
        the archive's own tool; only the mint under the policy differs from the one attestation."""
        record = json.loads((self.record_directory() / "record.json").read_text())
        original = bytes.fromhex(record["ledger_evidence"]["transaction_bytes"])
        policy, name = bytes.fromhex(record["policy_id"]), bytes.fromhex(record["token"]["name"])
        entry = bytes.fromhex("581c") + policy + bytes.fromhex("a1" "5820") + name + b"\x01"
        at = original.rindex(entry)  # the mint field follows the outputs, which hold the same entry
        self.assertEqual(original.count(entry), 2)
        other = bytes.fromhex("581c") + policy + bytes.fromhex("a2" "5820") + name + b"\x01" + bytes.fromhex("5820") + bytes([7]) * 32 + b"\x01"
        for what, changed in (
            ("an extra entry under the policy", original[:at] + other + original[at + len(entry):]),
            ("a quantity of two", original[:at] + entry[:-1] + b"\x02" + original[at + len(entry):]),
        ):
            envelope = Path(tempfile.mkdtemp(dir=self.scratch)) / "transaction"
            envelope.write_text(json.dumps({"type": "Witnessed Tx ConwayEra", "description": "", "cborHex": changed.hex()}))
            shown = self.archive.cardano_cli("conway", "transaction", "txid", "--tx-file", envelope)
            self.assertEqual(shown.returncode, 0, what + shown.stderr)

            def change(record, changed=changed, shown=shown):
                record["ledger_evidence"]["transaction_bytes"] = changed.hex()
                record["transaction"].update({"id": json.loads(shown.stdout)["txhash"], "size": len(changed)})
            made = self.replay(self.altered(change))
            self.assertNotEqual(made.returncode, 0, what)
            self.assertIn("mint entries", made.stderr, what)
            self.assertIn("transaction bytes", made.stdout, what)

    def altered_transaction(self, change):
        """A record whose transaction bytes are changed by `change`, with the identifier found again by
        the archive's own tool, so that bytes and identifier agree."""
        record = json.loads((self.record_directory() / "record.json").read_text())
        changed = change(bytes.fromhex(record["ledger_evidence"]["transaction_bytes"]))
        envelope = Path(tempfile.mkdtemp(dir=self.scratch)) / "transaction"
        envelope.write_text(json.dumps({"type": "Witnessed Tx ConwayEra", "description": "", "cborHex": changed.hex()}))
        shown = self.archive.cardano_cli("conway", "transaction", "txid", "--tx-file", envelope)
        self.assertEqual(shown.returncode, 0, shown.stderr)

        def apply(record):
            record["ledger_evidence"]["transaction_bytes"] = changed.hex()
            record["transaction"]["id"] = json.loads(shown.stdout)["txhash"]
        return self.altered(apply)

    def test_a_transaction_marked_invalid_is_refused_though_its_bytes_and_identifier_agree(self):
        def invalidate(original):
            self.assertEqual(original[-2:], b"\xf5\xf6")  # valid, no auxiliary data
            return original[:-2] + b"\xf4\xf6"
        made = self.replay(self.altered_transaction(invalidate))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("marked invalid", made.stderr)

    def test_a_record_that_disagrees_with_what_the_replay_recomputes_is_refused_for_each_figure(self):
        def quantity(record):
            record["token"]["quantity"] = 2

        def public_inputs(record):
            text = record["public_inputs"]
            record["public_inputs"] = text[:-2] + ("00" if text[-2:] != "00" else "01")

        def script_size(record):
            record["script_size"] += 1

        def reference(record):
            record["reference_output"] = "cd" * 32 + "#0"

        def units(record):
            record["transaction"]["execution_units"]["steps"] += 1
        for what, change, label in (
            ("a quantity of two that the transaction does not mint", quantity, "mint entries"),
            ("public inputs that are not the record's", public_inputs, "public inputs"),
            ("a script size that is not the applied policy's", script_size, "script size"),
            ("a reference output the transaction does not read", reference, "reference output"),
            ("execution units the transaction does not declare", units, "execution units"),
        ):
            made = self.replay(self.altered(change))
            self.assertNotEqual(made.returncode, 0, what)
            self.assertIn(label, made.stderr, what)

    def test_each_lookup_is_replayed_through_a_source_of_its_own_and_every_answer_must_be_used(self):
        def conflicting(record):
            answers = record["ledger_evidence"]["answers"]
            at = next(i for i, a in enumerate(answers) if a["request"]["path"] == "/tip")
            second = json.loads(json.dumps(answers[at]))
            second["response"] = answers[at]["response"].replace("4100003", "4100004")
            answers.insert(at + 1, second)

        def other_network(record):
            # The second session's genesis names another network: a shared source would not ask again.
            genesis = [a for a in record["ledger_evidence"]["answers"] if a["request"]["path"] == "/genesis"]
            genesis[1]["response"] = genesis[1]["response"].replace('"1"', '"764824073"')

        def extra(record):
            record["ledger_evidence"]["answers"].append(
                {"request": {"method": "GET", "path": "/tip", "body": None}, "date": "2026-12-06", "response": "[]"})
        for what, change, needle in (
            ("two different answers to one request", conflicting, "two different answers"),
            ("a second lookup whose genesis names another network", other_network, "changed-body lookup"),
            ("an answer the replay never asks for", extra, "did not ask for"),
        ):
            made = self.replay(self.altered(change))
            self.assertNotEqual(made.returncode, 0, what)
            self.assertIn(needle, made.stdout + made.stderr, what)

    def test_a_recorded_request_body_that_is_neither_null_nor_text_is_refused(self):
        def change(record):
            record["ledger_evidence"]["answers"][0]["request"]["body"] = 5
        made = self.replay(self.altered(change))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("neither null nor text", made.stderr)

    def test_nothing_the_run_keeps_while_it_works_is_made_in_the_temporary_directory(self):
        """The log of recorded answers and the record before its search are in the state directory;
        a temporary directory that is inside a checkout would otherwise receive unsearched answers."""
        watched = self.scratch / "watched-temporary-directory"
        watched.mkdir()
        chain = type("History", (FakeHistory,), {
            "address": self.address, "submissions": [], "archive": self.archive, "mint_id": None,
            "parameters": json.loads((KOIOS_DATA / "protocol-parameters.json").read_text())["response"],
            "work": self.scratch / "temporary-work", "watched": watched,
        })
        server = ThreadingHTTPServer(("127.0.0.1", 0), chain)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        made = run(
            ["bash", TOOLS / "run-test-network-release.sh", "--local-archive", DOWNLOAD,
             "--work", self.scratch / "temporary-work", "--state", self.scratch / "temporary-state",
             "--koios-url", f"http://127.0.0.1:{server.server_port}", "--record", self.scratch / "temporary-records",
             "--program", self.archive.directory / "verifiable-encryption",
             "--env", "wait_seconds=0", "--env", "wait_attempts=3", TAG, self.key],
            env={**os.environ, "TMPDIR": str(watched)},
        )
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        self.assertFalse(chain.watched_was_used, "something was kept in the temporary directory during the run")
        self.assertEqual(len(list((self.scratch / "temporary-records").iterdir())), 1)

    def recheck(self, directory, url=None):
        return self.archive.program(
            "recheck-run", "--koios-url", url or f"http://127.0.0.1:{self.server.server_port}", directory,
        )

    def test_the_live_recheck_confirms_a_record_the_service_still_holds(self):
        made = self.recheck(self.record_directory())
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        self.assertEqual(made.stdout.strip().splitlines()[-1], "confirmed")
        self.assertIn("attested", made.stdout)

    def test_the_live_recheck_names_why_it_is_unconfirmed_and_never_passes_then(self):
        def with_id(record):
            record["transaction"]["id"] = "11" * 32

        def with_bytes(record):
            text = record["ledger_evidence"]["transaction_bytes"]
            record["ledger_evidence"]["transaction_bytes"] = text[:40] + ("0" if text[40] != "0" else "1") + text[41:]
        for what, directory, reason in (
            ("a transaction the service does not have", self.altered(with_id), "missing transaction"),
            ("other bytes than the service holds", self.altered(with_bytes), "bytes differ"),
        ):
            made = self.recheck(directory)
            self.assertEqual(made.returncode, 1, what)
            self.assertEqual(made.stdout.strip().splitlines()[-1], f"unconfirmed: {reason}", what)
        self.chain.followers = 2
        try:
            shallow = self.recheck(self.record_directory())
        finally:
            self.chain.followers = 3
        self.assertEqual(shallow.returncode, 1)
        self.assertEqual(shallow.stdout.strip().splitlines()[-1], "unconfirmed: insufficient depth")
        self.chain.partial_cbor = True
        try:
            partial = self.recheck(self.record_directory())
        finally:
            self.chain.partial_cbor = False
        self.assertEqual(partial.returncode, 1, "a partial answer with the recorded bytes passed")
        self.assertEqual(partial.stdout.strip().splitlines()[-1], "unconfirmed: incomplete query")
        gone = self.recheck(self.record_directory(), "http://127.0.0.1:1")
        self.assertEqual(gone.returncode, 1)
        self.assertTrue(gone.stdout.strip().splitlines()[-1].startswith("unconfirmed: lookup unavailable"))

    def test_a_record_that_names_another_token_than_the_one_computed_is_refused(self):
        def change(record):
            record["token"]["name"] = "00" * 32
        made = self.replay(self.altered(change))
        self.assertNotEqual(made.returncode, 0)
        self.assertIn("token name", made.stdout + made.stderr)


class Leak(Environment):
    """A service whose answer carries a secret: the run ends well, and nothing reaches the destination
    of the record, because the record is searched before it is moved there."""

    def test_a_record_that_would_hold_a_secret_is_not_written_to_its_destination(self):
        chain = type("History", (FakeHistory,), {
            "address": self.address, "submissions": [], "archive": self.archive, "mint_id": None,
            "parameters": json.loads((KOIOS_DATA / "protocol-parameters.json").read_text())["response"],
            "work": self.scratch / "leak-work",
            "leak": ', "note": "%s"' % json.loads(self.key.read_text())["cborHex"],
        })
        server = ThreadingHTTPServer(("127.0.0.1", 0), chain)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        records = self.scratch / "leak-records"
        made = tool(
            "run-test-network-release.sh", "--local-archive", DOWNLOAD, "--work", self.scratch / "leak-work",
            "--state", self.scratch / "leak-state", "--koios-url", f"http://127.0.0.1:{server.server_port}",
            "--record", records, "--program", self.archive.directory / "verifiable-encryption",
            "--env", "wait_seconds=0", "--env", "wait_attempts=3", TAG, self.key,
        )
        self.assertNotEqual(made.returncode, 0, made.stdout + made.stderr)
        self.assertIn("held a secret", made.stderr)
        self.assertFalse(records.exists(), "the destination was made before the record was searched")


class Endpoints(unittest.TestCase):
    """The stand-in services answer the endpoints of the real service, and the list of those is
    checked against what the real service gave."""

    def test_every_pinned_endpoint_is_the_one_of_a_response_recorded_from_the_real_service(self):
        pinned = {key: value.split()[1] for key, value in ENDPOINTS.items() if value.startswith("pinned ")}
        self.assertGreaterEqual(len(pinned), 7)
        for (method, path), name in pinned.items():
            recorded = json.loads((KOIOS_DATA / name).read_text())
            self.assertEqual(recorded["method"], method, name)
            self.assertEqual(recorded["url"].split("/api/v1")[1].split("?")[0], path, name)
            self.assertIn("200", recorded["status"], name)

    def test_the_other_endpoints_name_the_day_the_real_service_was_asked(self):
        for (method, path), evidence in ENDPOINTS.items():
            if not evidence.startswith("pinned "):
                self.assertRegex(evidence, r"^probe 20\d\d-\d\d-\d\d$", f"{method} {path}")

    def test_a_stand_in_refuses_an_endpoint_the_real_service_does_not_have_though_it_could_answer_it(self):
        chain = type("Chain", (FakeChain,), {"submissions": [], "address": "addr", "parameters": ""})
        server = ThreadingHTTPServer(("127.0.0.1", 0), chain)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        ask = lambda path: urllib.request.Request(f"http://127.0.0.1:{server.server_port}{path}", data=b"x", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as misnamed:
            urllib.request.urlopen(ask("/submit_tx"))
        self.assertEqual(misnamed.exception.code, 404)
        self.assertEqual(chain.submissions, [])
        # The control: the same stand-in takes the submission under the name the real service has.
        self.assertEqual(urllib.request.urlopen(ask("/submittx")).status, 200)
        self.assertEqual(len(chain.submissions), 1)

    def test_the_recorded_answers_of_the_recorder_tests_are_of_listed_endpoints(self):
        for (method, target, _), (status, _) in EXACT_ANSWERS.items():
            path = target.removeprefix("/api/v1").split("?")[0]
            if status == 200:
                self.assertIn((method, path), ENDPOINTS, target)


class PartialBytes(Environment):
    """The bytes of the mint are read through the verifier's source, so an answer that the service
    marks as partial is refused even when its first row has the right bytes, and no record is made."""

    def test_a_partial_answer_for_the_bytes_of_the_mint_stops_the_run_and_makes_no_record(self):
        chain = type("History", (FakeHistory,), {
            "address": self.address, "submissions": [], "archive": self.archive, "mint_id": None,
            "parameters": json.loads((KOIOS_DATA / "protocol-parameters.json").read_text())["response"],
            "work": self.scratch / "partial-work", "partial_cbor": True,
        })
        server = ThreadingHTTPServer(("127.0.0.1", 0), chain)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        records = self.scratch / "partial-records"

        def run_with(work, state, partial):
            chain.partial_cbor = partial
            return tool(
                "run-test-network-release.sh", "--local-archive", DOWNLOAD, "--work", self.scratch / work,
                "--state", self.scratch / state, "--koios-url", f"http://127.0.0.1:{server.server_port}",
                "--record", records, "--program", self.archive.directory / "verifiable-encryption",
                "--env", "wait_seconds=0", "--env", "wait_attempts=3", TAG, self.key,
            )
        made = run_with("partial-work", "partial-state", True)
        self.assertNotEqual(made.returncode, 0, made.stdout + made.stderr)
        self.assertIn("no record is made", made.stderr)
        self.assertFalse(records.exists(), "a record was made from a partial answer")


class Writer(Environment):
    """The writer takes the decision on the confirmation from the verifier's own output."""

    def fixture(self, scratch, change):
        work, evidence, answers, _, _ = Record.completed(self, scratch)
        change(work)
        return self.write_record(scratch, work, evidence, answers)

    def write_record(self, scratch, work, evidence, answers):
        return tool(
            "run-record.py", "write", "--workdir", work, "--tag", TAG, "--date", "2026-12-06",
            "--answers", answers, "--transaction-bytes", evidence, "--out", scratch / "record",
        )

    archive_directory = Record.archive_directory

    def test_a_result_the_verifier_did_not_call_attested_is_not_recorded_whatever_its_depth(self):
        def pending(work):
            text = (work / "verify-output").read_text()
            (work / "verify-output").write_text(text.replace("attested for key", "pending for key", 1))
        with tempfile.TemporaryDirectory() as scratch:
            made = self.fixture(Path(scratch), pending)
            self.assertNotEqual(made.returncode, 0)
            self.assertIn("did not report the mint attested", made.stderr)

    def test_the_depth_is_the_one_the_verifier_reported_and_no_second_threshold_is_applied(self):
        def deeper(work):
            text = (work / "verify-output").read_text()
            (work / "verify-output").write_text(text.replace("blocks after the inclusion block: 3", "blocks after the inclusion block: 5"))
        with tempfile.TemporaryDirectory() as scratch:
            made = self.fixture(Path(scratch), deeper)
            self.assertEqual(made.returncode, 0, made.stderr)
            record = json.loads((Path(scratch) / "record" / "record.json").read_text())
            self.assertEqual(record["confirmation_blocks"], 5)


class ChangedCiphertext(unittest.TestCase):
    """The page's block that changes one body byte, run on every first word that matters."""

    @classmethod
    def setUpClass(cls):
        cls.scratch = Path(tempfile.mkdtemp(prefix="changed."))
        steps = cls.scratch / "steps"
        assert tool("walkthrough.py", "extract", WALKTHROUGH, steps).returncode == 0
        index = [line.split("\t") for line in (steps / "index.tsv").read_text().splitlines()]
        (number,) = [n for n, _, title in index if title.startswith("Make the changed ciphertext")]
        cls.block = steps / f"{number}.sh"
        # The modulus is the one the archive's own specification prints.
        unpacked = Archive(cls.scratch)
        specification = unpacked.program("format").stdout
        cls.modulus = int(re.search(r"modulus of the field, `([0-9a-f]{64})`", specification).group(1), 16)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.scratch, ignore_errors=True)

    def change(self, first_word):
        work = Path(tempfile.mkdtemp(dir=self.scratch))
        body = first_word.to_bytes(32, "big") + b"".join((7 + i).to_bytes(32, "big") for i in range(4))
        (work / "ciphertext").write_bytes(bytes(64) + body)
        made = run(["bash", "-c", f"set -euo pipefail; cd {work}; . {self.block}"], env={"PATH": os.environ["PATH"]})
        self.assertEqual(made.returncode, 0, made.stderr)
        return (work / "ciphertext").read_bytes(), (work / "changed-ciphertext").read_bytes()

    def test_every_word_of_the_changed_ciphertext_stays_below_the_modulus_for_every_first_word(self):
        p = self.modulus
        for first_word in (p - 1, p - 2, 0, 1, 255, 2**248 - 1, 2**248, 0x73 << 248, (0x73 << 248) + 5):
            self.assertLess(first_word, p)
            original, changed = self.change(first_word)
            self.assertEqual(len(changed), len(original))
            self.assertEqual([i for i, (a, b) in enumerate(zip(original, changed)) if a != b], [64])
            for index in range(5):
                word = int.from_bytes(changed[64 + 32 * index: 96 + 32 * index], "big")
                self.assertLess(word, p, f"first word {first_word:x}: word {index} is not below the modulus")


class ServiceName(unittest.TestCase):
    def helpers_block(self, variable):
        steps = Path(tempfile.mkdtemp()) / "steps"
        self.addCleanup(shutil.rmtree, steps.parent, ignore_errors=True)
        self.assertEqual(tool("walkthrough.py", "extract", WALKTHROUGH, steps).returncode, 0)
        index = [line.split("\t") for line in (steps / "index.tsv").read_text().splitlines()]
        (number,) = [n for n, _, title in index if title.startswith("Name the service")]
        script = f'{variable}; . {steps}/{number}.sh; printf %s "$koios"'
        return run(["bash", "-c", script], env={"PATH": os.environ["PATH"]}).stdout

    def test_the_service_is_the_public_one_unless_the_reader_names_another(self):
        self.assertEqual(self.helpers_block(":"), "https://preprod.koios.rest/api/v1")
        self.assertEqual(self.helpers_block("koios=http://127.0.0.1:1/api/v1"), "http://127.0.0.1:1/api/v1")


class ExactService(BaseHTTPRequestHandler):
    """A stand-in for the public service that answers by the exact request it receives: the method,
    the path with its query and the body. A request it was not given an answer for gets a 404, and
    every request it did get is kept as it arrived."""
    answers = {}
    received = []

    def reply(self, method):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        self.received.append((method, self.path, body))
        status, text = self.answers.get((method, self.path, body), (404, "no answer for this exact request"))
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(text.encode())

    def do_GET(self):
        self.reply("GET")

    def do_POST(self):
        self.reply("POST")

    def log_message(self, *arguments):
        pass


POSITIVE = "/api/v1/asset_history?_asset_policy=" + "a1" * 28 + "&_asset_name=" + "b2" * 32
CHANGED = "/api/v1/asset_history?_asset_policy=" + "a1" * 28 + "&_asset_name=" + "c3" * 32
TRANSACTIONS = json.dumps({"_tx_hashes": ["d4" * 32], "_inputs": False, "_assets": True})
BLOCKS = json.dumps({"_block_hashes": ["e5" * 32]})
SUBMISSION = b"\x84\xa4\x00\x81\x82\x58\x20" + bytes(range(40))
EXACT_ANSWERS = {
    ("GET", "/api/v1/genesis", b""): (200, '[{"networkmagic": "1"}]'),
    ("GET", POSITIVE, b""): (200, '[{"policy_id": "a1", "minting_txs": [{"tx_hash": "d4", "quantity": "1"}]}]'),
    ("GET", CHANGED, b""): (200, "[]"),
    ("GET", "/api/v1/tip", b""): (200, '[{"hash": "ab", "block_height": 7, "abs_slot": 9}]'),
    ("POST", "/api/v1/tx_info", TRANSACTIONS.encode()): (200, '[{"tx_hash": "d4"}]'),
    ("POST", "/api/v1/block_info", BLOCKS.encode()): (200, '[{"hash": "e5"}]'),
    ("POST", "/api/v1/submittx", SUBMISSION): (200, '"accepted"'),
    ("GET", "/api/v1/address_info", b""): (404, "no such thing"),
}


class Recorder(unittest.TestCase):
    def setUp(self):
        service = type("Service", (ExactService,), {"answers": EXACT_ANSWERS, "received": []})
        self.service = service
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), service)
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()
        self.scratch = Path(tempfile.mkdtemp(prefix="recorder."))
        self.log = self.scratch / "log.jsonl"
        self.process = subprocess.Popen(
            ["python3", str(TOOLS / "koios-recorder.py"), "--upstream",
             f"http://127.0.0.1:{self.upstream.server_port}", "--log", str(self.log), "--port", "0"],
            stdout=subprocess.PIPE, text=True,
        )
        started = re.search(r"port (\d+)", self.process.stdout.readline())
        self.assertIsNotNone(started, "the recorder did not say which port it listens on")
        self.port = int(started.group(1))

    def tearDown(self):
        self.process.terminate()
        self.process.wait()
        self.upstream.shutdown()
        shutil.rmtree(self.scratch, ignore_errors=True)

    def ask(self, method, path, body=None):
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, method=method)
        try:
            with urllib.request.urlopen(request) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    def logged(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_every_request_reaches_the_service_byte_for_byte_and_every_answer_comes_back_unchanged(self):
        sent = [
            ("GET", "/api/v1/genesis", None), ("GET", POSITIVE, None), ("GET", CHANGED, None),
            ("GET", "/api/v1/tip", None), ("POST", "/api/v1/tx_info", TRANSACTIONS.encode()),
            ("POST", "/api/v1/block_info", BLOCKS.encode()), ("POST", "/api/v1/submittx", SUBMISSION),
        ]
        for method, path, body in sent:
            self.assertEqual(self.ask(method, path, body), EXACT_ANSWERS[(method, path, body or b"")], path)
        self.assertEqual(self.service.received, [(m, p, b or b"") for m, p, b in sent])

    def test_the_lookup_answers_are_logged_with_their_requests_and_nothing_else(self):
        for method, path, body in (
            ("GET", "/api/v1/genesis", None), ("GET", POSITIVE, None), ("GET", CHANGED, None),
            ("GET", "/api/v1/tip", None), ("POST", "/api/v1/tx_info", TRANSACTIONS.encode()),
            ("POST", "/api/v1/block_info", BLOCKS.encode()),
            ("POST", "/api/v1/submittx", SUBMISSION), ("GET", "/api/v1/address_info", None),
            ("GET", "/api/v1/tip?never=asked", None),
        ):
            self.ask(method, path, body)
        entries = self.logged()
        self.assertEqual(
            [(e["request"]["method"], e["request"]["path"], e["request"]["body"]) for e in entries],
            [("GET", "/genesis", None), ("GET", POSITIVE[len("/api/v1"):], None),
             ("GET", CHANGED[len("/api/v1"):], None), ("GET", "/tip", None),
             ("POST", "/tx_info", TRANSACTIONS), ("POST", "/block_info", BLOCKS)],
        )
        self.assertEqual(
            [e["response"] for e in entries],
            [EXACT_ANSWERS[key][1] for key in (
                ("GET", "/api/v1/genesis", b""), ("GET", POSITIVE, b""), ("GET", CHANGED, b""),
                ("GET", "/api/v1/tip", b""), ("POST", "/api/v1/tx_info", TRANSACTIONS.encode()),
                ("POST", "/api/v1/block_info", BLOCKS.encode()))],
        )
        for entry in entries:
            self.assertEqual(set(entry), {"request", "date", "response"})
            self.assertRegex(entry["date"], r"^\d{4}-\d{2}-\d{2}$")


class Answers(unittest.TestCase):
    def test_the_answers_of_a_run_are_those_of_its_last_two_lookups(self):
        def entry(path, response, body=None):
            return {"request": {"method": "GET", "path": path, "body": body}, "date": "2026-12-06", "response": response}
        log = [entry("/genesis", "g"), entry("/asset_history?a", "mint-run"),
               entry("/genesis", "g"), entry("/asset_history?a", "waiting"),
               entry("/genesis", "g"), entry("/asset_history?a", "found"), entry("/tip", "t"),
               entry("/genesis", "g"), entry("/asset_history?b", "[]")]
        with tempfile.TemporaryDirectory() as scratch:
            source = Path(scratch) / "all.jsonl"
            source.write_text("".join(json.dumps(each) + "\n" for each in log))
            made = tool("run-record.py", "answers", source)
            self.assertEqual(made.returncode, 0, made.stderr)
            kept = [json.loads(line) for line in made.stdout.splitlines()]
            self.assertEqual([e["response"] for e in kept], ["g", "found", "t", "g", "[]"])
            one = Path(scratch) / "one.jsonl"
            one.write_text(json.dumps(log[0]) + "\n")
            self.assertNotEqual(tool("run-record.py", "answers", one).returncode, 0)
            self.assertNotEqual(tool("run-record.py", "answers", Path(scratch) / "missing.jsonl").returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
