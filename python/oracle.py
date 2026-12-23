"""The Attribute Gate collusion game, for your own computer.

Every game makes a fresh FAME authority, issues Bob a key with only Doctor and
Eve a key with only Cardiology, and protects a fresh record under
"Doctor AND Cardiology". Your build_input() returns three bytes that say who
gives each part of one spliced key:

    byte 0: who gives the shared parts sk0 and sk' (0 = Bob, 1 = Eve)
    byte 1: who gives the Doctor component         (0 = Bob, 1 = Eve)
    byte 2: who gives the Cardiology component     (0 = Bob, 1 = Eve)

You win a game only if the spliced key opens the fresh record: FAME decryption
must return the right value, so that the AES-GCM check accepts the record.

The page runs real FAME over BLS12-381. This kit uses fame_model.py, which
writes every group element as its exponent, so the same equations run with
plain integers. Titles, details and refusals are the same as on the page.
"""

from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from fame_model import SecureRandom, SeededRandom, decrypt, encrypt, keygen, setup

EXERCISES = ("fame-collusion-build",)
SALT = b"crypto-lab-attribute-gate/FAME-KEM/salt/v1"
INFO = b"crypto-lab-attribute-gate/FAME-KEM/AES-256-GCM/v1"
POLICY = b"(Doctor AND Cardiology)"
SELECTOR_BYTES = 3

ABSENT = (
    "Selected component is absent",
    "Bob has only a Doctor component and Eve has only a Cardiology component. Your bytes asked a holder "
    "for a component that this holder never received, so no key was built and nothing was decrypted.",
)
REJECTED = (
    "Collusion splice rejected",
    "The spliced key had both components that the policy asks for, so FAME decryption ran. But each key is "
    "blinded with its own random values, and the blinding of the borrowed component does not cancel against "
    "the other key's sk0 and sk'. Decryption returned a wrong value, and the AES-GCM check rejected the fresh record.",
)
OPENED = (
    "Fresh target authenticated",
    "All parts of the key came from one holder, so FAME decryption returned the right value and the AES-GCM "
    "check accepted the fresh record.",
)


class GameError(Exception):
    """A broken rule. It ends the game as an error, never as a win."""


@dataclass(frozen=True)
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict


def _key(exponent):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=INFO).derive(exponent.to_bytes(32, "big"))


def read_selectors(answer):
    """Check the answer in the same order and with the same words as the page."""
    if type(answer) is not bytes:
        raise GameError("build_input() must return bytes, not text, a number or a list.")
    if len(answer) != SELECTOR_BYTES:
        raise GameError(f"Wrong length: build_input() must be exactly {SELECTOR_BYTES} bytes, but you sent {len(answer)}.")
    for index, value in enumerate(answer):
        if value not in (0, 1):
            raise GameError(f"build_input() byte {index} must be 0 or 1 (0 = Bob, 1 = Eve), but it is {value}.")
    return answer


class BuildGame:
    def __init__(self, rng=None, coherent_holder=None):
        """coherent_holder ("bob" or "eve") is for tests only: that holder gets both attributes."""
        self._rng = SecureRandom() if rng is None else rng
        self._coherent_holder = coherent_holder
        self.last = None
        self._closed = False

    def _deal(self):
        # Your program takes no oracle, so its answer cannot depend on the game.
        # The authority, keys and record are made only after the answer arrives:
        # while your program runs, there is nothing secret in this process to find.
        coherent_holder = self._coherent_holder
        self._master = setup(self._rng)
        both = ("Doctor", "Cardiology")
        self._holders = (
            keygen(self._master, both if coherent_holder == "bob" else ("Doctor",), self._rng, "challenge-doctor"),
            keygen(self._master, both if coherent_holder == "eve" else ("Cardiology",), self._rng, "challenge-cardiology"),
        )
        self._message = self._rng.scalar("gt:challenge-record-key")
        self._ciphertext = encrypt(self._master, self._message, self._rng)
        self._record = b"fresh-record:" + self._rng.bytes("challenge-record", 16).hex().encode()
        self._nonce = self._rng.bytes("challenge-gcm", 12)
        self._sealed = AESGCM(_key(self._message)).encrypt(self._nonce, self._record, POLICY)

    def finish(self, answer):
        if self._closed:
            raise GameError("This game has ended. Start a fresh game.")
        self._closed = True
        selectors = read_selectors(answer)
        self._deal()
        global_holder, doctor_holder, cardiology_holder = selectors
        doctor = self._holders[doctor_holder]["components"].get("Doctor")
        cardiology = self._holders[cardiology_holder]["components"].get("Cardiology")
        if doctor is None or cardiology is None:
            self.last = {"selectors": list(selectors), "decryption_ran": False, "authenticated": False}
            return Outcome(False, *ABSENT, self.last)
        global_key = self._holders[global_holder]
        spliced = {
            "sk0": global_key["sk0"],
            "prime": global_key["prime"],
            "components": {"Doctor": doctor, "Cardiology": cardiology},
        }
        recovered = decrypt(self._ciphertext, spliced)
        try:
            authenticated = AESGCM(_key(recovered)).decrypt(self._nonce, self._sealed, POLICY) == self._record
        except Exception:
            authenticated = False
        self.last = {"selectors": list(selectors), "decryption_ran": True, "authenticated": authenticated}
        return Outcome(authenticated, *(OPENED if authenticated else REJECTED), self.last)


def create_game(exercise=EXERCISES[0], seed=None, coherent_holder=None):
    """A fresh game. seed and coherent_holder are for the tests only."""
    if exercise not in EXERCISES:
        raise ValueError(f"unknown exercise {exercise!r}; this kit has {', '.join(EXERCISES)}")
    return BuildGame(SeededRandom(seed) if seed is not None else None, coherent_holder)
