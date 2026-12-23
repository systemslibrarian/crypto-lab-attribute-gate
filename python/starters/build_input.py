def build_input() -> bytes:
    # Return 3 bytes. Each byte is 0 for Bob or 1 for Eve.
    # byte 0: who gives the shared key parts sk0 and sk'
    # byte 1: who gives the Doctor component
    # byte 2: who gives the Cardiology component
    # Bob was issued only Doctor. Eve was issued only Cardiology.
    # TODO: choose the 3 bytes of the strongest spliced key.
    return bytes([0, 0, 0])
