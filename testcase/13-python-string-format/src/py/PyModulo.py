import os


def handle(a: int) -> int:
    b = int(os.environ.get('N'))
    return a % b
