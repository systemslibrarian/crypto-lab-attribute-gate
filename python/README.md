# Attribute Gate Python Challenge kit

This kit runs the Attribute Gate Challenge on your own computer, with the same
rules as the Challenge panel on the page.

## The game

- An authority issues two keys. Bob's key has only the attribute **Doctor**.
  Eve's key has only the attribute **Cardiology**.
- A fresh record is sealed under the policy **Doctor AND Cardiology**, so
  neither Bob nor Eve can open it alone.
- Your program builds one spliced key from parts of the two keys. A FAME key
  has shared parts `sk0` and `sk'` and one component for each attribute.
- Every game starts again with a new authority, new keys and a new record.

## What your program returns

Write `def build_input() -> bytes:`. It takes no oracle. It returns exactly
3 bytes, and each byte is `0` (Bob) or `1` (Eve):

1. byte 0: who gives the shared parts `sk0` and `sk'`;
2. byte 1: who gives the Doctor component;
3. byte 2: who gives the Cardiology component.

For example, `return bytes([0, 0, 0])`, as in the starter.

## How a game ends

- **Fresh target authenticated** (a win): the spliced key opened the record.
  FAME decryption returned the right value, and the AES-GCM check accepted
  the record.
- **Collusion splice rejected** (a loss): the key had both components, so
  decryption ran, but it returned a wrong value and AES-GCM rejected the record.
- **Selected component is absent** (a loss): you asked a holder for a
  component that this holder does not have, so no key was built.
- An error, never a win: a value that is not bytes (a list, a text or a
  number), a length other than 3, or a byte other than 0 or 1. The error
  messages are the same as on the page.

Predict before you run: which of the 8 possible answers build a key with
both components, and how many of 10 records do you expect them to open?

## Run it

The kit needs Python 3.10 or newer and the `cryptography` package for
HKDF-SHA-256 and AES-256-GCM.

```bash
python3 -m pip install -r requirements.txt
python3 run_game.py starters/build_input.py
python3 run_game.py solutions/strongest_splice.py --trials 20
python3 -m unittest discover -s tests -v
```

`run_game.py` plays 10 fresh games unless you give `--trials`. For 20 games
or fewer it prints the result of each game. It ends with the number of wins
and a 95% Wilson interval, as the page does.

As on the page, your program runs in a separate Python process. Only its 3
bytes come back to `run_game.py`, which holds the game. One game may take at
most 4 seconds, and an error ends the whole run without a success rate.

## What is in the kit

- `starters/build_input.py`: the starter from the page. Start here.
- `solutions/strongest_splice.py`: the worked answer, with comments.
- `oracle.py`: the game. `run_game.py` loads it in its own process, never in
  your program's process. It makes the authority, the keys and the record
  after your program has answered.
- `fame_model.py`: the FAME equations. The page runs real FAME over the
  BLS12-381 curve. This file writes every group element as its exponent, so
  a pairing becomes a multiplication of two numbers. It shows the same
  algebra; it is not real ABE and it is not secure.
- `run_game.py`: the runner. It starts your program in a separate Python
  process and judges the 3 bytes that come back.
- `labkit/`: the byte helpers (`hex`, `xor`, `blocks`, `concat`, `equal`,
  `complement`, `fill`) that the page also has.
- `fixtures/selectors.json`: the result of all 8 answers in one fixed game,
  checked by the page's tests and by this kit's tests.
- `kp_gpsw_model.py`: a separate model that checks the lab's KP-FAME and GPSW
  vectors. You do not need it for the Challenge.

0 wins in a sample is evidence about these attempts, not a proof that FAME
resists collusion.
