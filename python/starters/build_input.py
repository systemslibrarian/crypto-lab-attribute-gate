def build_input() -> bytes:
    # byte 0 chooses global sk0/skPrime: 0 = Bob, 1 = Eve
    # byte 1 chooses the Doctor component: 0 = Bob, 1 = Eve
    # byte 2 chooses the Cardiology component: 0 = Bob, 1 = Eve
    return bytes([0, 0, 0])
