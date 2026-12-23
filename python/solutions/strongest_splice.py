def build_input() -> bytes:
    # Only Bob has a Doctor component, so byte 1 is 0 (Bob).
    # Only Eve has a Cardiology component, so byte 2 is 1 (Eve).
    # Byte 0 may be either holder. Here Bob gives sk0 and sk'.
    # The key now has both components that the policy asks for, so decryption runs.
    # It still fails: Eve's component is blinded with Eve's own random values,
    # and they do not cancel against Bob's sk0 and sk'.
    return bytes([0, 0, 1])
