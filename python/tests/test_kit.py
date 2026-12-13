import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import GameError, create_game
from run_game import load_program


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures" / "selectors.json").read_text(encoding="utf-8"))
        cls.solution = staticmethod(load_program(ROOT / "solutions" / "strongest_splice.py"))

    def test_native_model_independently_reproduces_every_browser_fixture(self):
        for expected in self.fixture["outcomes"]:
            game = create_game(self.fixture["seed"])
            won = game.finish(bytes(expected["selectors"]))
            self.assertEqual(won, expected["authenticated"])
            self.assertEqual(game.last, expected)

    def test_both_strongest_splices_run_decryption_and_fail_authentication(self):
        for selectors in (bytes((0, 0, 1)), bytes((1, 0, 1))):
            game = create_game("strongest-splice")
            self.assertFalse(game.finish(selectors))
            self.assertTrue(game.last["decryption_ran"])
            self.assertFalse(game.last["authenticated"])

    def test_missing_components_fail_before_decryption(self):
        game = create_game("missing-component")
        self.assertFalse(game.finish(bytes((0, 0, 0))))
        self.assertFalse(game.last["decryption_ran"])

    def test_known_solution_is_the_strongest_bob_global_splice(self):
        game = create_game("known-solution")
        answer = self.solution()()
        self.assertEqual(answer, bytes((0, 0, 1)))
        self.assertFalse(game.finish(answer))
        self.assertTrue(game.last["decryption_ran"])

    def test_return_validation_fails_closed(self):
        for answer in ("text", bytearray((0, 0, 1)), bytes((0, 1)), bytes((0, 0, 2))):
            game = create_game("invalid")
            with self.assertRaises(GameError):
                game.finish(answer)


if __name__ == "__main__":
    unittest.main()
