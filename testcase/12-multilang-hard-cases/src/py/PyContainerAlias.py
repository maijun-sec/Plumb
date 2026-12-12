import os


def handle():
    items = [os.environ.get('NAME')]
    print(items[0])
