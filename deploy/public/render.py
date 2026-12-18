def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Unexpected installed template; expected exactly one " + old.splitlines()[0])
    return text.replace(old, new)
