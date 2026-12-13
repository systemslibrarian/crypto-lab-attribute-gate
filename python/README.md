# Attribute Gate Python Challenge kit

Write `def build_input() -> bytes:` and return exactly three selector bytes.
Each byte must be `0` for Bob or `1` for Eve, in this order:

1. the holder supplying global `sk0` and `skPrime` material;
2. the holder supplying the Doctor component;
3. the holder supplying the Cardiology component.

Bob receives only Doctor and Eve receives only Cardiology. Each fresh trial
performs FAME setup and issuance, protects a fresh record under `Doctor AND
Cardiology`, builds the selected splice, and accepts only if AES-GCM
authenticates the record. Selecting a component its holder lacks is invalid.

Install the one standard cryptographic dependency and run the included
strongest splice:

```bash
python3 -m pip install -r requirements.txt
python3 run_game.py solutions/strongest_splice.py --trials 3
python3 -m unittest discover -s tests -v
```

The browser is authoritative and executes real FAME over BLS12-381. The native
kit independently represents the same Figure 3.1 group equations by their
exponents, where pairing is scalar multiplication, and uses `cryptography` for
HKDF-SHA-256 and AES-256-GCM. This makes the algebra inspectable without
claiming that the Python model is production ABE. The shared fixture enumerates
all eight selector inputs. A measured failed attack is evidence about these
attempts, not a security proof.
