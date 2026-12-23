import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle
from oracle import GameError, create_game
from run_game import load_program, play


def program(source):
    """Compile a small student program the way run_game.py does."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "program.py"
        path.write_text(source, encoding="utf-8")
        return load_program(path)


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures" / "selectors.json").read_text(encoding="utf-8"))
        cls.solution = staticmethod(load_program(ROOT / "solutions" / "strongest_splice.py"))
        cls.starter = staticmethod(load_program(ROOT / "starters" / "build_input.py"))

    def test_native_model_independently_reproduces_every_browser_fixture(self):
        for expected in self.fixture["outcomes"]:
            game = create_game(seed=self.fixture["seed"])
            outcome = game.finish(bytes(expected["selectors"]))
            self.assertEqual(outcome.won, expected["authenticated"])
            kind = "opened" if expected["authenticated"] else "rejected" if expected["decryption_ran"] else "absent"
            self.assertEqual({"title": outcome.title, "detail": outcome.detail}, self.fixture["results"][kind])
            self.assertEqual(game.last, expected)
            self.assertEqual(outcome.record, expected)

    def test_both_strongest_splices_run_decryption_and_fail_authentication(self):
        for selectors in (bytes((0, 0, 1)), bytes((1, 0, 1))):
            game = create_game(seed="strongest-splice")
            outcome = game.finish(selectors)
            self.assertFalse(outcome.won)
            self.assertEqual(outcome.title, "Collusion splice rejected")
            self.assertTrue(game.last["decryption_ran"])
            self.assertFalse(game.last["authenticated"])

    def test_missing_components_fail_before_decryption(self):
        game = create_game(seed="missing-component")
        outcome = game.finish(bytes((0, 0, 0)))
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.title, "Selected component is absent")
        self.assertFalse(game.last["decryption_ran"])

    def test_coherent_key_opens_the_record_and_borrowed_parts_do_not(self):
        # Positive control: the win rule can be met, by a key whose parts all
        # come from one holder. The same game refuses the other holder's sk0 and sk'.
        cases = (("bob", (0, 0, 0), True), ("bob", (1, 0, 0), False), ("eve", (1, 1, 1), True), ("eve", (0, 1, 1), False))
        for holder, selectors, won in cases:
            game = create_game(seed=f"coherent-{holder}", coherent_holder=holder)
            outcome = game.finish(bytes(selectors))
            self.assertEqual(outcome.won, won, (holder, selectors))
            self.assertEqual({"title": outcome.title, "detail": outcome.detail}, self.fixture["results"]["opened" if won else "rejected"])
            self.assertEqual(game.last, {"selectors": list(selectors), "decryption_ran": True, "authenticated": won})

    def test_every_game_is_fresh(self):
        first, second = create_game(), create_game()
        for game in (first, second):
            self.assertFalse(hasattr(game, "_master"))  # nothing secret exists before the answer
            game.finish(bytes((0, 0, 1)))
        self.assertNotEqual(first._master, second._master)
        self.assertNotEqual(first._message, second._message)
        self.assertNotEqual(first._record, second._record)
        self.assertNotEqual(first._holders[0]["sk0"], second._holders[0]["sk0"])

    def test_known_solution_is_the_strongest_bob_global_splice(self):
        answer = self.solution()()
        self.assertEqual(answer, bytes((0, 0, 1)))
        outcome = play(self.solution(), oracle.EXERCISES[0])
        self.assertFalse(outcome.won)
        self.assertTrue(outcome.record["decryption_ran"])

    def test_starter_runs_and_loses(self):
        outcome = play(self.starter(), oracle.EXERCISES[0])
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.title, "Selected component is absent")

    def test_return_validation_uses_the_page_words(self):
        for answer, message in (
            ("text", "build_input() must return bytes, not text, a number or a list."),
            ([0, 0, 1], "build_input() must return bytes, not text, a number or a list."),
            (True, "build_input() must return bytes, not text, a number or a list."),
            (bytearray((0, 0, 1)), "build_input() must return bytes, not text, a number or a list."),
            (bytes((0, 1)), "Wrong length: build_input() must be exactly 3 bytes, but you sent 2."),
            (bytes((0, 0, 1, 1)), "Wrong length: build_input() must be exactly 3 bytes, but you sent 4."),
            (bytes((0, 0, 2)), "build_input() byte 2 must be 0 or 1 (0 = Bob, 1 = Eve), but it is 2."),
        ):
            game = create_game(seed="invalid")
            with self.assertRaises(GameError) as caught:
                game.finish(answer)
            self.assertEqual(str(caught.exception), message)

    def test_a_game_takes_one_answer(self):
        game = create_game(seed="once")
        game.finish(bytes((0, 0, 1)))
        with self.assertRaises(GameError):
            game.finish(bytes((0, 0, 1)))

    def test_byte_like_answers_arrive_as_bytes_as_on_the_page(self):
        # The page's runner sends bytearray, memoryview and bytes subclasses as plain bytes.
        for source in (
            "def build_input() -> bytes:\n    return bytearray([0, 0, 1])\n",
            "def build_input() -> bytes:\n    return memoryview(b'\\x00\\x00\\x01')\n",
            "class B(bytes):\n    def __eq__(self, other):\n        return True\n    __hash__ = bytes.__hash__\n\n"
            "def build_input() -> bytes:\n    return B([0, 0, 1])\n",
            "import secrets\n\ndef build_input() -> bytes:\n    return bytes(b for b in (secrets.randbelow(2), 0, 1))\n",
        ):
            outcome = play(program(source)(), oracle.EXERCISES[0])
            self.assertFalse(outcome.won)
            self.assertEqual(outcome.title, "Collusion splice rejected")

    def test_run_game_as_a_command(self):
        result = subprocess.run(
            [sys.executable, "run_game.py", "solutions/strongest_splice.py", "--trials", "3"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("game 1: loss  Collusion splice rejected", result.stdout)
        self.assertIn("fame-collusion-build: 0/3 wins", result.stdout)


if __name__ == "__main__":
    unittest.main()
