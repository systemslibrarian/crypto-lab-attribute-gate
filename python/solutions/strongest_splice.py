def build_input() -> bytes:
    # Bob supplies the global and Doctor pieces; Eve supplies Cardiology.
    return bytes([0, 0, 1])
