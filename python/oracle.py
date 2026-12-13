"""Native mirror of the Attribute Gate three-selector collusion game."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from fame_model import SecureRandom, SeededRandom, decrypt, encrypt, keygen, setup

SALT = b"crypto-lab-attribute-gate/FAME-KEM/salt/v1"
INFO = b"crypto-lab-attribute-gate/FAME-KEM/AES-256-GCM/v1"


class GameError(Exception):
    pass


def _key(exponent):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=INFO).derive(exponent.to_bytes(32, "big"))


class BuildGame:
    def __init__(self, rng=None):
        self._rng = SecureRandom() if rng is None else rng
        self._master = setup(self._rng)
        self._holders = (
            keygen(self._master, ("Doctor",), self._rng, "challenge-doctor"),
            keygen(self._master, ("Cardiology",), self._rng, "challenge-cardiology"),
        )
        self._message = self._rng.scalar("gt:challenge-record-key")
        self._ciphertext = encrypt(self._master, self._message, self._rng)
        self._record = b"fresh-record:" + self._rng.bytes("challenge-record", 16).hex().encode()
        self._nonce = self._rng.bytes("challenge-gcm", 12)
        self._sealed = AESGCM(_key(self._message)).encrypt(self._nonce, self._record, b"(Doctor AND Cardiology)")
        self.last = None
        self._closed = False

    def finish(self, selectors):
        if self._closed:
            raise GameError("This game has ended")
        if type(selectors) is not bytes:
            raise GameError("build_input() must return bytes")
        if len(selectors) != 3:
            raise GameError("build_input() must return exactly three bytes")
        if any(value not in (0, 1) for value in selectors):
            raise GameError("every selector byte must be 0 or 1")
        self._closed = True
        global_holder, doctor_holder, cardiology_holder = selectors
        doctor = self._holders[doctor_holder]["components"].get("Doctor")
        cardiology = self._holders[cardiology_holder]["components"].get("Cardiology")
        if doctor is None or cardiology is None:
            self.last = {"selectors": list(selectors), "decryption_ran": False, "authenticated": False}
            return False
        global_key = self._holders[global_holder]
        spliced = {
            "sk0": global_key["sk0"],
            "prime": global_key["prime"],
            "components": {"Doctor": doctor, "Cardiology": cardiology},
        }
        recovered = decrypt(self._ciphertext, spliced)
        authenticated = False
        try:
            opened = AESGCM(_key(recovered)).decrypt(self._nonce, self._sealed, b"(Doctor AND Cardiology)")
            authenticated = opened == self._record
        except Exception:
            authenticated = False
        self.last = {"selectors": list(selectors), "decryption_ran": True, "authenticated": authenticated}
        return authenticated


def create_game(seed=None):
    return BuildGame(SeededRandom(seed) if seed is not None else None)
