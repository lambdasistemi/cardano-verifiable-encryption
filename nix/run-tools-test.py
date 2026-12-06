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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
TOOLS, WALKTHROUGH, DOWNLOAD, KOIOS_DATA = (Path(argument).resolve() for argument in sys.argv[1:5])
del sys.argv[1:5]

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
    reference_mode = ""

    @property
    def script(self):
        return (self.work / "applied-policy").read_text().strip()

    @property
    def policy_id(self):
        return (self.work / "policy-id").read_text().strip()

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
            entry["value"] = "2000000"
        return entry

    def reply(self, status, text):
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(text.encode())

    def do_GET(self):
        route = self.path.split("?")[0]
        if route == "/genesis":
            self.reply(200, '[{"networkmagic": "1"}]')
        elif route == "/cli_protocol_params":
            self.reply(200, self.parameters)
        else:
            self.reply(404, "unknown")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path == "/submit_tx":
            self.submissions.append(body)
            if self.lose_the_answer:
                self.connection.close()
                return
            self.reply(200, '"accepted"')
        elif self.path == "/address_info":
            self.reply(200, json.dumps([{"utxo_set": [
                {"tx_hash": self.funding.split("#")[0], "tx_index": 0, "value": "20000000", "asset_list": []}]}]))
        elif self.path == "/utxo_info":
            asked = json.loads(body)["_utxo_refs"]
            if self.reference_mode == "503" and any(each != self.funding for each in asked):
                self.reply(503, "the service is busy")
                return
            entries = [entry for entry in map(self.output, asked) if entry]
            if self.reference_mode == "no_script":
                for entry in entries:
                    entry.pop("reference_script")
            self.reply(200, json.dumps(entries))
        else:
            self.reply(404, "unknown")

    def log_message(self, *arguments):
        pass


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
