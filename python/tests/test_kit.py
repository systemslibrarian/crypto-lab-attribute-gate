import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle
from labkit import helpers
from oracle import GameError, create_game
import run_game
from run_game import GameStopped, play

SOLUTION = (ROOT / "solutions" / "strongest_splice.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "build_input.py").read_text(encoding="utf-8")


def in_this_process(source):
    """Define a program in this test's own process, for tests that call it directly."""
    namespace = {"__name__": "__student__"}
    namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
    exec(compile(source, "<program>", "exec"), namespace)
    return namespace["build_input"]


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures" / "selectors.json").read_text(encoding="utf-8"))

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
        answer = in_this_process(SOLUTION)()
        self.assertEqual(answer, bytes((0, 0, 1)))
        outcome = play(SOLUTION, oracle.EXERCISES[0])
        self.assertFalse(outcome.won)
        self.assertTrue(outcome.record["decryption_ran"])

    def test_starter_runs_and_loses(self):
        outcome = play(STARTER, oracle.EXERCISES[0])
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
            outcome = play(source, oracle.EXERCISES[0])
            self.assertFalse(outcome.won)
            self.assertEqual(outcome.title, "Collusion splice rejected")

    def test_the_game_is_not_in_the_program_process(self):
        # Look for the game itself (its class, or a dict with the game's field
        # types), never for key names alone.
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'BuildGame':\n"
            "        return True\n"
            "    return isinstance(value, dict) and isinstance(value.get('_closed'), bool) "
            "and type(value.get('_rng')).__name__ in ('SecureRandom', 'SeededRandom')\n"
            "def build_input() -> bytes:\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    if 'oracle' in sys.modules or 'fame_model' in sys.modules:\n"
            "        raise RuntimeError('found the game module')\n"
            "    return bytes([0, 0, 1])\n"
        )
        outcome = play(search, game=create_game(seed="search"))
        self.assertEqual((outcome.won, outcome.title), (False, "Collusion splice rejected"))
        # The same search finds a game that lives in the program's own process.
        game = create_game(seed="search")
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            in_this_process(search)()
        self.assertFalse(game._closed)

    def test_a_program_cannot_change_the_game(self):
        # Each program tries to turn on the test-only coherent holder, or to
        # replace the game's judge. The game is in another process, so each
        # answer is judged as it is.
        for source, title in (
            (
                "import sys\n"
                "def build_input() -> bytes:\n"
                "    frame = sys._getframe()\n"
                "    while frame is not None:\n"
                "        game = frame.f_locals.get('game')\n"
                "        if game is not None and hasattr(game, '_coherent_holder'):\n"
                "            game._coherent_holder = 'bob'\n"
                "        frame = frame.f_back\n"
                "    return bytes([0, 0, 0])\n",
                "Selected component is absent",
            ),
            (
                "import gc\n"
                "def build_input() -> bytes:\n"
                "    for value in gc.get_objects():\n"
                "        if type(value).__name__ == 'BuildGame':\n"
                "            value._coherent_holder = 'eve'\n"
                "    return bytes([1, 1, 1])\n",
                "Selected component is absent",
            ),
            (
                "def build_input() -> bytes:\n"
                "    import oracle as lab\n"
                "    lab.BuildGame.finish = lambda self, answer: lab.Outcome(True, 'patched', 'patched', {})\n"
                "    return bytes([0, 0, 1])\n",
                "Collusion splice rejected",
            ),
        ):
            outcome = play(source, game=create_game(seed="tamper"))
            self.assertEqual((outcome.won, outcome.title), (False, title), source)
        # Control: the first program wins when the game is in its own process.
        game = create_game(seed="tamper")
        self.assertTrue(game.finish(in_this_process(
            "import sys\n"
            "def build_input() -> bytes:\n"
            "    sys._getframe(1).f_locals['game']._coherent_holder = 'bob'\n"
            "    return bytes([0, 0, 0])\n"
        )()).won)

    def test_program_errors_end_the_run(self):
        for source, message in (
            ("def build_input() -> bytes:\n    return None\n", run_game.NOTHING_MESSAGE),
            ("def build_input() -> bytes:\n    return [0, 0, 1]\n", "build_input() must return bytes, not text, a number or a list."),
            ("def build_input() -> bytes:\n    return 2**60\n", "too large to send"),
            ("def build_input() -> bytes:\n    return bytes([0, 0, 2])\n", "build_input() byte 2 must be 0 or 1 (0 = Bob, 1 = Eve), but it is 2."),
            ("def build_input(oracle) -> bytes:\n    return oracle.finish(bytes([0, 0, 1]))\n", "The oracle has no method 'finish'."),
            ("def build_input() -> bytes:\n    raise SystemExit(0)\n", run_game.EXIT_MESSAGE),
            ("import os\ndef build_input() -> bytes:\n    os._exit(0)\n", run_game.ENDED_MESSAGE),
            ("def attack_me() -> bytes:\n    return bytes([0, 0, 1])\n", run_game.ENTRY_MESSAGE),
        ):
            game = create_game(seed="errors")
            with self.assertRaisesRegex(GameStopped, re.escape(message), msg=source):
                play(source, game=game)

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        slow = SOLUTION.replace("    return bytes([0, 0, 1])\n", "    import time\n    time.sleep(3)\n    return bytes([0, 0, 1])\n")
        self.assertNotEqual(slow, SOLUTION)
        with self.assertRaisesRegex(GameStopped, "took longer than 0.5 seconds"):
            play(slow, game=create_game(seed="slow"), time_limit=0.5)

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
